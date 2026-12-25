package backend

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// ApprovalCallbackRuntime resolves the current generation for every tap and
// admin command. Wire once before starting the Telegram poller.
type ApprovalCallbackRuntime interface {
	Current() (*lifecycle.Engine, error)
	Legacy() *lifecycle.LegacyService
	// ResolveAdmin maps a record handle or unique request_id to its record's
	// handle and generation; unavailable while no generation serves.
	ResolveAdmin(string) (*lifecycle.Engine, string, error)
	// Snapshots holds /deny_all and /cancel snapshots across generations.
	Snapshots() *lifecycle.Snapshots
}

type telegramApprovalCallbacks struct {
	runtime      ApprovalCallbackRuntime
	legacy       *TelegramLegacyNotifier
	mu           sync.Mutex
	queues       map[string][]*tgbotapi.CallbackQuery
	count        int
	liveOffers   map[string]*liveOfferState
	liveOfferSeq uint64
	ctx          context.Context
	cancel       context.CancelFunc
	joined       sync.WaitGroup
	closed       bool
}

func (t *TelegramBackend) AttachApprovalCallbacks(runtime ApprovalCallbackRuntime, legacy *TelegramLegacyNotifier) error {
	if runtime == nil || runtime.Legacy() == nil || runtime.Snapshots() == nil || legacy == nil || legacy.backend != t || t.approvalCallbacks != nil {
		return errors.New("telegram: invalid callback runtime")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.approvalCallbacks = &telegramApprovalCallbacks{
		runtime:    runtime,
		legacy:     legacy,
		queues:     make(map[string][]*tgbotapi.CallbackQuery),
		liveOffers: make(map[string]*liveOfferState),
		ctx:        ctx,
		cancel:     cancel,
	}
	t.approvalCommands = map[string]func(*tgbotapi.Message){
		"renotify": t.handleRenotify,
		"pending":  t.handlePending,
		"deny_all": t.handleDenyAll,
		"cancel":   t.handleCancel,
		"live":     t.handleLive,
		"revoke":   t.handleRevoke,
		"servers":  t.handleServers,
	}
	return nil
}

// CloseApprovalCallbacks stops intake and joins the bounded early-tap queues.
// Call it before closing the runtime so refusal audits can still be written.
func (t *TelegramBackend) CloseApprovalCallbacks() {
	c := t.approvalCallbacks
	if c == nil {
		return
	}
	c.mu.Lock()
	c.closed = true
	clear(c.liveOffers)
	c.cancel()
	c.mu.Unlock()
	c.joined.Wait()
}

const maxTelegramCallbackBytes = 64

func parseApprovalCallback(data string) (string, string, string, bool) {
	decision, _, handle, challenge, ok := parseApprovalVoteCallback(data)
	return decision, handle, challenge, ok
}

// parseApprovalVoteCallback parses v:a:<card12>:<chal16>, v:d:<card12>:<chal16>,
// and capped approve callbacks v:a<i>:<card12>:<chal16> for i in 0..3.
// capPreset is -1 when no validity-cap preset is encoded.
func parseApprovalVoteCallback(data string) (decision string, capPreset int, handle, challenge string, ok bool) {
	if len(data) > maxTelegramCallbackBytes {
		return "", -1, "", "", false
	}
	fields := strings.Split(data, ":")
	if len(fields) != 4 || fields[0] != "v" || !ap.ValidCardHandle(fields[2]) || !ap.ValidChallenge(fields[3]) {
		return "", -1, "", "", false
	}
	switch fields[1] {
	case "a":
		return ap.VoteApprove, -1, fields[2], fields[3], true
	case "d":
		return ap.VoteDeny, -1, fields[2], fields[3], true
	case "a0":
		return ap.VoteApprove, 0, fields[2], fields[3], true
	case "a1":
		return ap.VoteApprove, 1, fields[2], fields[3], true
	case "a2":
		return ap.VoteApprove, 2, fields[2], fields[3], true
	case "a3":
		return ap.VoteApprove, 3, fields[2], fields[3], true
	default:
		return "", -1, "", "", false
	}
}

// parseRevokeCallback parses v:k:<snapshot ID 12>:<record handle 16>:<challenge 16> (50 bytes).
func parseRevokeCallback(data string) (snapshotID, recordHandle, challenge string, ok bool) {
	if len(data) > maxTelegramCallbackBytes {
		return "", "", "", false
	}
	fields := strings.Split(data, ":")
	if len(fields) != 5 || fields[0] != "v" || fields[1] != "k" ||
		!ap.ValidCardHandle(fields[2]) || !ap.ValidRecordHandle(fields[3]) || !ap.ValidChallenge(fields[4]) {
		return "", "", "", false
	}
	return fields[2], fields[3], fields[4], true
}

func capSecondsForKind(kind ap.Kind, preset int) (int, bool) {
	switch kind {
	case ap.KindStandingGrant:
		if preset >= 0 && preset < len(ap.ValidityCapPresetsGrant) {
			return ap.ValidityCapPresetsGrant[preset], true
		}
	case ap.KindCommandJob, ap.KindTransfer:
		if preset >= 0 && preset < len(ap.ValidityCapPresetsExec) {
			return ap.ValidityCapPresetsExec[preset], true
		}
	}
	return 0, false
}

func (t *TelegramBackend) answerApprovalCallback(cb *tgbotapi.CallbackQuery, text string) {
	t.enqueueNotification(func() {
		if _, err := t.bot.Request(tgbotapi.NewCallback(cb.ID, text)); err != nil && t.logger != nil {
			t.logger.Printf("answer approval callback: %s", redactToken(err))
		}
	})
}

func (t *TelegramBackend) handleApprovalCallback(cb *tgbotapi.CallbackQuery) {
	if strings.HasPrefix(cb.Data, "v:x:") {
		t.handleSnapshotConfirm(cb)
		return
	}
	if strings.HasPrefix(cb.Data, "v:k:") {
		t.handleRevokeConfirm(cb)
		return
	}
	if strings.HasPrefix(cb.Data, removeServerPrefix) {
		t.handleRemoveServer(cb)
		return
	}
	if strings.HasPrefix(cb.Data, readsPrefix) {
		t.handleReads(cb)
		return
	}
	_, _, handle, challenge, ok := parseApprovalVoteCallback(cb.Data)
	if !ok {
		t.answerApprovalCallback(cb, "invalid request")
		return
	}
	c := t.approvalCallbacks
	if c == nil {
		t.answerApprovalCallback(cb, lifecycle.LegacyTapRefused)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ready, legacy, err := c.readiness(handle, challenge)
	bound := cb.From != nil && cb.From.ID == t.allowedUserID && cb.Message != nil && cb.Message.Chat != nil
	if bound {
		if legacy {
			bound = cb.Message.Chat.ID == ready.Destination.ChatID
		} else {
			bound = cb.Message.Chat.ID == t.allowedUserID && cb.Message.Chat.IsPrivate()
		}
	}
	if c.closed || !bound {
		t.castApprovalCallback(cb, true, nil, nil)
		return
	}
	if queue, exists := c.queues[handle]; exists {
		if len(queue) >= 4 || c.count >= 64 {
			t.answerApprovalCallback(cb, "not ready — tap again")
			return
		}
		c.queues[handle] = append(queue, cb)
		c.count++
		return
	}
	if err != nil || !ready.Pending {
		t.castApprovalCallback(cb, false, nil, nil)
		return
	}
	if c.count >= 64 {
		t.answerApprovalCallback(cb, "not ready — tap again")
		return
	}
	deadline := c.runtime.Legacy().CallbackElapsed() + 10*time.Second
	c.queues[handle] = []*tgbotapi.CallbackQuery{cb}
	c.count++
	c.joined.Add(1)
	go t.waitApprovalCallbacks(handle, challenge, ready, deadline)
}

func (c *telegramApprovalCallbacks) readiness(handle, challenge string) (lifecycle.CallbackReadiness, bool, error) {
	legacy := c.runtime.Legacy()
	engine, err := c.runtime.Current()
	var ready lifecycle.CallbackReadiness
	if err == nil {
		ready, err = engine.CallbackReadiness(handle, challenge)
	}
	if legacy.HasHandle(handle) {
		// A handle shared by both planes cannot identify a unique authority.
		if err == nil {
			return lifecycle.CallbackReadiness{}, true, errors.New("ambiguous callback handle")
		}
		ready, err = legacy.CallbackReadiness(handle, challenge)
		return ready, true, err
	}
	return ready, false, err
}

func (t *TelegramBackend) waitApprovalCallbacks(handle, challenge string, ready lifecycle.CallbackReadiness, deadline time.Duration) {
	c := t.approvalCallbacks
	defer c.joined.Done()
	timer := time.NewTimer(max(0, deadline-c.runtime.Legacy().CallbackElapsed()))
	defer timer.Stop()
	refused := false
	generationClosed := ready.Closed
	for ready.Pending && !refused {
		select {
		case <-c.ctx.Done():
			refused = true
		case <-ready.Closed:
			refused = true
		case <-timer.C:
			remaining := deadline - c.runtime.Legacy().CallbackElapsed()
			refused = remaining <= 0
			if !refused {
				timer.Reset(remaining)
			}
		case <-ready.Changed:
		}
		c.mu.Lock()
		select {
		case <-ready.Closed:
			refused = true
		default:
		}
		next, _, err := c.readiness(handle, challenge)
		if err != nil {
			refused = true
		}
		ready = next
		c.mu.Unlock()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-generationClosed:
		refused = true
	default:
	}
	for _, cb := range c.queues[handle] {
		t.castApprovalCallback(cb, refused || c.closed, generationClosed, &deadline)
		c.count--
	}
	delete(c.queues, handle)
}

// The lifecycle owns replay, revision, expiry, and challenge validation. A failed
// transport binding is submitted with an invalid challenge solely for its audit.
func (t *TelegramBackend) castApprovalCallback(cb *tgbotapi.CallbackQuery, refuse bool, generation <-chan struct{}, deadline *time.Duration) {
	c := t.approvalCallbacks
	decision, capPreset, handle, challenge, _ := parseApprovalVoteCallback(cb.Data)
	vote := ap.CastVote{Operator: "telegram:" + strconv.FormatInt(t.allowedUserID, 10), Decision: decision, Authn: "telegram", Card: &ap.CardTap{Handle: handle, Challenge: challenge}}
	if cb.Message != nil {
		vote.Card.MsgID = int64(cb.Message.MessageID)
	}
	legacy := c.runtime.Legacy()
	engine, engineErr := c.runtime.Current()
	if generation != nil && engineErr != nil && !legacy.HasHandle(handle) {
		refuse = true
	}
	knownV2 := false
	var readiness lifecycle.CallbackReadiness
	var lookupErr error
	if engineErr == nil {
		readiness, lookupErr = engine.CallbackReadiness(handle, challenge)
		knownV2 = lookupErr == nil
		if generation != nil && readiness.Closed != generation && !legacy.HasHandle(handle) {
			refuse = true
		}
	}
	var lookupCode *ap.CodeError
	unknownV2 := errors.As(lookupErr, &lookupCode) && lookupCode.Code == ap.CodeNotFound
	if engineErr == nil && !knownV2 && !unknownV2 && !(legacy.HasHandle(handle) && callbackUnavailable(lookupErr)) {
		if generation != nil && callbackUnavailable(lookupErr) {
			t.refuseUnavailableCallback(cb, vote)
			return
		}
		t.answerApprovalCallback(cb, notVotedAnswer(lookupErr, decision))
		return
	}
	if legacy.HasHandle(handle) && knownV2 {
		t.answerApprovalCallback(cb, lifecycle.LegacyTapRefused)
		return
	}
	if !knownV2 && (legacy.HasHandle(handle) || engineErr == nil || refuse) {
		if capPreset >= 0 || !c.legacy.matchesCallback(handle, cb) {
			refuse = true
		}
		if refuse || (deadline != nil && legacy.CallbackElapsed() >= *deadline) {
			vote.Card.Challenge = ""
		}
		// Older requests live in memory only, so a restart leaves cards that nobody knows.
		unknown := unknownV2 && !legacy.HasHandle(handle)
		_, err := legacy.VoteLegacy(vote, func(result lifecycle.LegacyTapResult) {
			if unknown && !result.Resolved {
				result.Answer = tapUnknownCard
			}
			t.answerApprovalCallback(cb, result.Answer)
		})
		if err != nil {
			t.answerApprovalCallback(cb, approvalVoteAnswer(ap.Answer{}, err, decision))
		}
		return
	}
	if cb.From == nil || cb.From.ID != t.allowedUserID || cb.Message == nil || cb.Message.Chat == nil || cb.Message.Chat.ID != t.allowedUserID || !cb.Message.Chat.IsPrivate() {
		refuse = true
	}
	if engineErr != nil {
		t.answerApprovalCallback(cb, notVotedAnswer(engineErr, decision))
		return
	}
	if deadline != nil && legacy.CallbackElapsed() >= *deadline {
		refuse = true
	}
	if refuse {
		vote.Card.Challenge = ""
	} else if capPreset >= 0 {
		capSec, ok := capSecondsForKind(readiness.Kind, capPreset)
		if !ok {
			t.answerApprovalCallback(cb, "invalid request")
			return
		}
		vote.ValidityCap = capSec
	}
	answer, err := engine.Vote(vote)
	var voteCode *ap.CodeError
	if generation != nil && errors.As(err, &voteCode) && voteCode.Code == ap.CodeLifecycleUnavailable {
		t.refuseUnavailableCallback(cb, vote)
		return
	}
	if err == nil && answer.Noise && !refuse {
		if state, readErr := engine.CallbackReadiness(handle, challenge); readErr == nil && state.Decision != "" && state.MessageID == vote.Card.MsgID {
			t.answerApprovalCallback(cb, state.Decision)
			return
		}
		if sendInterrupted(readiness, answer) {
			t.answerApprovalCallback(cb, tapInterruptedCard)
			return
		}
	}
	t.answerApprovalCallback(cb, approvalVoteAnswer(answer, err, decision))
}

// Telegram shows at most 200 characters of an answer.
const (
	tapUnknownCard     = "this card is closed: the request ended, or the signer restarted since. If it is still needed, send it again"
	tapInterruptedCard = "the signer stopped while it sent this card, so its buttons don't work. For a new card, send /renotify and the handle from /pending"
)

// sendInterrupted reports whether the refused tap is on a card whose send no
// running signer finished: its message ID is not on record and nothing is being
// sent. The request still waits, but only /renotify gives it a card that works.
func sendInterrupted(card lifecycle.CallbackReadiness, refused ap.Answer) bool {
	return !card.Pending && card.MessageID == 0 && (refused.Reason == "undelivered" || refused.Reason == "stale_revision")
}

func callbackUnavailable(err error) bool {
	var code *ap.CodeError
	return errors.As(err, &code) && (code.Code == ap.CodeLifecycleUnavailable || code.Code == ap.CodeStorageUncertain)
}

func (t *TelegramBackend) refuseUnavailableCallback(cb *tgbotapi.CallbackQuery, vote ap.CastVote) {
	vote.Card.Challenge = ""
	_, err := t.approvalCallbacks.runtime.Legacy().VoteLegacy(vote, func(result lifecycle.LegacyTapResult) { t.answerApprovalCallback(cb, result.Answer) })
	if err != nil {
		t.answerApprovalCallback(cb, approvalVoteAnswer(ap.Answer{}, err, vote.Decision))
	}
}

// notVotedAnswer answers a tap that never became a vote. While the engine is
// down nobody knows whether an earlier tap was recorded, so it doesn't say.
func notVotedAnswer(err error, decision string) string {
	if callbackUnavailable(err) {
		return "signer recovering — tap again"
	}
	return approvalVoteAnswer(ap.Answer{}, err, decision)
}

func approvalVoteAnswer(answer ap.Answer, err error, decision string) string {
	if errors.Is(err, lifecycle.ErrEnrollOutcomeUnknown) {
		return lifecycle.DecisionNoOutcome
	}
	var refusal *ap.Refusal
	if errors.As(err, &refusal) && refusal.Name == ap.RefusalListUnusable {
		return lifecycle.TapListUnusable
	}
	var code *ap.CodeError
	if errors.As(err, &code) && (code.Code == ap.CodeStorageUncertain || code.Code == ap.CodeLifecycleUnavailable) {
		return "not recorded yet — tap again"
	}
	if answer.Reason == "stale_revision" || answer.Reason == "retired" {
		return "card updated — tap again"
	}
	if err != nil || answer.Noise || answer.Reason != "" {
		return lifecycle.LegacyTapRefused
	}
	if decision == ap.VoteApprove {
		if answer.Enrollment != nil && answer.Enrollment.State != ap.EnrollApplied {
			return lifecycle.DecisionNotApplied
		}
		return "approved"
	}
	return "denied"
}

type legacyCallbackBinding struct{ chat, message int64 }

func (n *TelegramLegacyNotifier) matchesCallback(handle string, cb *tgbotapi.CallbackQuery) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if cb.From == nil || cb.From.ID != n.backend.allowedUserID || cb.Message == nil || cb.Message.Chat == nil {
		return false
	}
	for _, entry := range n.entries {
		data := entry.artifact.Data()
		if data.Context.Handle == handle {
			return entry.messageID > 0 && entry.messageID == int64(cb.Message.MessageID) && data.Context.Destination.ChatID == cb.Message.Chat.ID
		}
	}
	binding, ok := n.bindings[handle]
	return ok && binding.message == int64(cb.Message.MessageID) && binding.chat == cb.Message.Chat.ID
}
