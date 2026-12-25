// Package signask is the asking side of an agent's request for one signature: ask
// the signer, wait until a person decides, and pick the signed line up. The agent
// sends the line itself. The texts here are for agents.
package signask

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// Signer is what a request needs of a signer. *sign.ApprovalClient is one.
type Signer interface {
	Ask(ctx context.Context, ask approvalwire.Ask) (approvalplan.AskState, error)
	Wait(ctx context.Context, ids []string, wait time.Duration) ([]approvalplan.Summary, error)
	Claim(ctx context.Context, requestID, planHash string, claimToken [32]byte) (approvalwire.ClaimAnswer, error)
	CancelAsk(ctx context.Context, requestID string, claimToken [32]byte) (approvalplan.AskState, error)
}

// NoSignature takes the place of a signed line that doesn't exist. Every gate
// refuses it. An empty line would look like a success, and the plain command would
// run on a server without a gate.
const NoSignature = "SSHGATE_SIG:none"

const (
	askTries  = 3
	awayPause = 5 * time.Second
	awayLimit = 10 * time.Minute
	pause     = time.Second

	noAnswer      = "the signer doesn't answer."
	longGone      = "the signer hasn't answered for 10 minutes. Tell the user."
	notAccepted   = "this signer no longer accepts this login or machine. Tell the user."
	unknownTicket = "the signer doesn't know this ticket, or no longer accepts this login or machine. Tell the user."
)

// Ticket is a request's ID and claim token. Whoever holds it owns the request, so
// it is a secret.
type Ticket struct {
	RequestID string
	Token     [32]byte
}

func (t Ticket) String() string { return t.RequestID + "." + hex.EncodeToString(t.Token[:]) }

// ParseTicket reads what String wrote. Its error doesn't repeat s.
func ParseTicket(s string) (Ticket, error) {
	id, token, _ := strings.Cut(s, ".")
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != len(Ticket{}.Token) || !approvalplan.ValidRequestID(id) {
		return Ticket{}, errors.New("this is not a ticket")
	}
	return Ticket{RequestID: id, Token: [32]byte(raw)}, nil
}

// Request is one ask. Only Ask knows what was asked for; with the ticket alone a
// request can still be picked up.
type Request struct {
	Ticket Ticket
	ask    approvalwire.Ask
}

// Signed is a line that the gate runs once, until Until at the latest.
type Signed struct {
	Line, Command, Account string
	Until                  time.Time
}

// Unsigned is the error of a request without a signed line. State is empty if the
// signer didn't say where the request stands. NoAnswer means that it said nothing
// at all: the request may be open, and its ticket good.
type Unsigned struct {
	State    approvalplan.AskStatus
	Text     string
	NoAnswer bool
}

func (u *Unsigned) Error() string { return u.Text }

// Open reports whether the same ticket can still get a signature.
func (u *Unsigned) Open() bool {
	return u.State == approvalplan.AskWaiting || u.State == approvalplan.AskApproved
}

// Ask sends a new request to s. An error is an *Unsigned or that of ctx; if the
// signer didn't answer, PickUp can still go on with the request.
func Ask(ctx context.Context, s Signer, server, command, reason string) (Request, approvalplan.AskState, error) {
	if strings.TrimSpace(command) == "" {
		return Request{}, approvalplan.AskState{}, &Unsigned{Text: "the command is blank. Nothing was asked."}
	}
	id, err := approvalplan.NewRequestID(rand.Reader)
	if err != nil {
		return Request{}, approvalplan.AskState{}, err
	}
	r := Request{Ticket: Ticket{RequestID: id}}
	_, _ = rand.Read(r.Ticket.Token[:]) // never fails
	r.ask = approvalwire.Ask{
		RequestID: id, ClaimTokenHash: approvalplan.ClaimTokenHash(r.Ticket.Token),
		Server: server, Command: command, Reason: reason,
		SubmitNotAfter: time.Now().UTC().Add(approvalplan.SyncSubmitWindow).Truncate(time.Second),
	}
	for try := 1; ; try++ {
		state, err := s.Ask(ctx, r.ask)
		if err == nil {
			return r, state, nil
		}
		if !away(err) || try == askTries {
			return r, approvalplan.AskState{}, refused(err, notAccepted)
		}
		if err := sleep(ctx, awayPause); err != nil {
			return r, approvalplan.AskState{}, err
		}
	}
}

// PickUp waits up to wait for a decision and returns the signed line. However it
// ends, the request stays as it is. If the signer doesn't answer, it calls onAway,
// which can be nil, once, tries again, and gives up after 10 minutes without any
// answer. An error is an *Unsigned or that of ctx.
func PickUp(ctx context.Context, s Signer, r Request, wait time.Duration, onAway func()) (Signed, error) {
	start := time.Now()
	heard, left := start, wait
	for {
		signed, err := r.try(ctx, s, min(left, approvalplan.AwaitMaxWait).Truncate(time.Second))
		if err == nil {
			return signed, nil
		}
		var open *Unsigned
		answered, next := errors.As(err, &open), pause
		switch {
		case answered && !open.Open():
			return Signed{}, open
		case !answered && !away(err):
			return Signed{}, refused(err, unknownTicket)
		case answered:
			heard = time.Now()
		default:
			open, next = &Unsigned{Text: noAnswer, NoAnswer: true}, awayPause
		}
		if time.Since(heard) >= awayLimit {
			return Signed{}, &Unsigned{Text: longGone, NoAnswer: true}
		}
		if left = wait - time.Since(start); left < time.Second {
			return Signed{}, open
		}
		if !answered && onAway != nil && ctx.Err() == nil {
			onAway()
			onAway = nil
		}
		if err := sleep(ctx, min(next, left)); err != nil {
			return Signed{}, err
		}
		if !answered && r.ask.RequestID != "" {
			// To a wait, a revoked machine looks like a signer that is down. The same
			// ask is the same request, and its answer says which it is. Whatever else
			// it says, the next wait says better.
			if _, err := s.Ask(ctx, r.ask); err == nil {
				heard = time.Now()
			} else if code, _ := refusal(err); code == approvalplan.CodeNotFound {
				return Signed{}, &Unsigned{Text: notAccepted}
			}
		}
		left = max(0, wait-time.Since(start))
	}
}

// try looks once, waits up to wait for a decision, and picks up what is approved.
func (r Request) try(ctx context.Context, s Signer, wait time.Duration) (Signed, error) {
	summaries, err := s.Wait(ctx, []string{r.Ticket.RequestID}, wait)
	if err != nil {
		return Signed{}, err
	}
	if len(summaries) != 1 {
		return Signed{}, errors.New("signask: the signer sent no summary")
	}
	sum := summaries[0]
	state := approvalplan.AskStatusOf(sum)
	if state == approvalplan.AskApproved || state == approvalplan.AskPickedUp {
		answer, err := s.Claim(ctx, r.Ticket.RequestID, sum.PlanHash, r.Ticket.Token)
		switch {
		case err != nil:
			return Signed{}, err
		case answer.Status == approvalplan.ClaimSignatures:
			return r.check(answer.Signatures)
		case answer.Status == approvalplan.ClaimNotReady:
			state = approvalplan.AskApproved
		case answer.Status == approvalplan.ClaimExpired && state == approvalplan.AskApproved:
			state = approvalplan.AskLapsed
		case answer.Status == approvalplan.ClaimExpired: // it was picked up before
		case answer.Reason == approvalplan.MintReasonRevoked:
			state = approvalplan.AskRevoked
		default:
			state = approvalplan.AskFailed
		}
	}
	text := texts[state]
	if state == approvalplan.AskLapsed && sum.DecidedAt != nil {
		text = strings.Replace(text, "approval", "approval of "+sum.DecidedAt.UTC().Format("15:04 UTC"), 1)
	}
	return Signed{}, &Unsigned{State: state, Text: text}
}

// check refuses what isn't one signed line for this request. The signature itself
// is for the gate to check.
func (r Request) check(lines []string) (Signed, error) {
	misfit := &Unsigned{Text: "the signer's answer doesn't fit this request. Nothing was sent. Tell the user."}
	if len(lines) != 1 {
		return Signed{}, misfit
	}
	sig, p, err := sigwire.DecodeSigned(lines[0])
	if err != nil || p.V != sigwire.EnvelopeV2 || r.ask.Command != "" && p.Cmd != r.ask.Command {
		return Signed{}, misfit
	}
	// Decoding skips line breaks and whatever follows a space.
	if again, err := sigwire.EncodeSigned(sig, p); err != nil || again != lines[0] {
		return Signed{}, misfit
	}
	until := time.Unix(p.Exp, 0).UTC().Add(sigwire.MaxClockSkew)
	if !time.Now().Before(until) {
		return Signed{}, &Unsigned{State: approvalplan.AskPickedUp, Text: texts[approvalplan.AskPickedUp]}
	}
	return Signed{Line: lines[0], Command: p.Cmd, Account: p.User, Until: until}, nil
}

// Cancel takes a request back. The text says what that means for its signature.
func Cancel(ctx context.Context, s Signer, t Ticket) (approvalplan.AskState, string, error) {
	state, err := s.CancelAsk(ctx, t.RequestID, t.Token)
	if err != nil {
		return approvalplan.AskState{}, "", refused(err, unknownTicket)
	}
	text := texts[state.State]
	switch {
	case state.State == approvalplan.AskCanceled || state.State == approvalplan.AskRevoked:
		text = "taken back. Nothing was signed."
	case state.State == approvalplan.AskPickedUp && state.Until != nil && time.Now().Before(*state.Until):
		text = "too late: it was picked up. The signed line can still run once, until " + Clock(*state.Until) + "."
	}
	return state, text, nil
}

// Clock is t as the texts show it.
func Clock(t time.Time) string { return t.UTC().Format("15:04:05 UTC") }

// texts says what a state without a signed line means for the agent.
var texts = map[approvalplan.AskStatus]string{
	approvalplan.AskWaiting:  "still waiting for human approval.",
	approvalplan.AskApproved: "approved, but the signer isn't ready to sign yet.",
	approvalplan.AskPickedUp: "this signature has ended. Check whether the command ran before you ask again.",
	approvalplan.AskDenied:   "a person denied this. Don't ask again, also not in other words: ask the user.",
	approvalplan.AskExpired:  "nobody decided this. Nothing was signed. Tell the user.",
	approvalplan.AskLapsed:   "the approval ran out before the pick-up. Nothing was signed. Ask again if it is still needed.",
	approvalplan.AskCanceled: "this request was taken back. Don't ask again by yourself: ask the user.",
	approvalplan.AskRevoked:  "this request was taken back. Don't ask again by yourself: ask the user.",
	approvalplan.AskFailed:   "the signer couldn't do this. Nothing was signed. Tell the user.",
}

// refused is what err, the end of a call to the signer, means for the agent.
// notFound is the text for not_found.
func refused(err error, notFound string) error {
	code, message := refusal(err)
	text := "this request was refused: " + message
	switch {
	case code == approvalplan.CodeSubmitWindowClosed || code == approvalplan.CodeSubmitWindowAhead:
		text = "this computer's clock and the signer's differ. Nothing was asked. Tell the user."
	case code == approvalplan.CodeQueueFull:
		text = "too many requests are open at the signer. Nothing was asked. Tell the user."
	case away(err):
		return &Unsigned{Text: noAnswer, NoAnswer: true}
	case errors.Is(err, fs.ErrPermission):
		text = "this login may not use the signer's socket: the user must add it to the group sshgatesigner."
	case errors.Is(err, approvalwire.ErrSignerIncompatible):
		text = "this signer is too old for requests: the user must update it."
	case code == approvalplan.CodeNotFound:
		text = notFound
	case code == approvalplan.CodeInvalidClaim:
		text = unknownTicket
	}
	return &Unsigned{Text: text}
}

// away reports whether the same call can still succeed later.
func away(err error) bool {
	if code, _ := refusal(err); code != "" {
		return code.Retryable()
	}
	return !errors.Is(err, fs.ErrPermission) && !errors.Is(err, approvalwire.ErrSignerIncompatible)
}

// refusal returns what a signer, or the check before the call, said against a
// request. The code is empty for any other error.
func refusal(err error) (approvalplan.Code, string) {
	var wire *approvalwire.WireError
	var local *approvalplan.CodeError
	switch {
	case errors.As(err, &wire):
		return wire.Code, wire.Message
	case errors.As(err, &local):
		return local.Code, strings.TrimSpace(local.Field + " " + local.Msg)
	}
	return "", ""
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return ctx.Err()
	}
}
