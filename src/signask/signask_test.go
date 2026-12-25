package signask

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

var _ Signer = (*sign.ApprovalClient)(nil)

// fake answers each call with the function of that name; n counts the calls.
type fake struct {
	ask      func(n int) error
	wait     func(n int, d time.Duration) (ap.Summary, error)
	claim    func(n int) (aw.ClaimAnswer, error)
	cancel   func() (ap.AskState, error)
	asked    []aw.Ask
	waited   []time.Duration
	claims   int
	claimed  named
	canceled named
}

// named is what a claim or a cancel names.
type named struct {
	id, planHash string
	token        [32]byte
}

func (f *fake) Ask(_ context.Context, a aw.Ask) (ap.AskState, error) {
	f.asked = append(f.asked, a)
	if f.ask != nil {
		if err := f.ask(len(f.asked)); err != nil {
			return ap.AskState{}, err
		}
	}
	return ap.AskState{RequestID: a.RequestID, Server: "web-1", Account: "deploy", State: ap.AskWaiting}, nil
}

func (f *fake) Wait(ctx context.Context, _ []string, d time.Duration) ([]ap.Summary, error) {
	f.waited = append(f.waited, d)
	s, err := f.wait(len(f.waited), d)
	if err == nil && s.ApprovalStatus == ap.ApprovalPending {
		err = sleep(ctx, d)
	}
	return []ap.Summary{s}, err
}

func (f *fake) Claim(_ context.Context, id, planHash string, token [32]byte) (aw.ClaimAnswer, error) {
	f.claims++
	f.claimed = named{id, planHash, token}
	return f.claim(f.claims)
}

func (f *fake) CancelAsk(_ context.Context, id string, token [32]byte) (ap.AskState, error) {
	f.canceled = named{id: id, token: token}
	return f.cancel()
}

const change = "systemctl restart nginx"

// line is what a signer hands out for command, good for a minute.
func line(t *testing.T, edit func(*sigwire.SigPayload)) string {
	t.Helper()
	now := time.Now().Unix()
	p := sigwire.SigPayload{Cmd: change, TS: now, Exp: now + 60, Nonce: strings.Repeat("A", 22), Host: "SHA256:x",
		V: sigwire.EnvelopeV2, Ctx: string(sigwire.ContextExec), Kid: strings.Repeat("a", 16), User: "deploy"}
	if edit != nil {
		edit(&p)
	}
	s, err := sigwire.EncodeSigned(make([]byte, 64), p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signatures(lines ...string) func(int) (aw.ClaimAnswer, error) {
	return func(int) (aw.ClaimAnswer, error) {
		return aw.ClaimAnswer{Status: ap.ClaimSignatures, Signatures: lines}, nil
	}
}

func always(s ap.Summary) func(int, time.Duration) (ap.Summary, error) {
	return func(int, time.Duration) (ap.Summary, error) { return s, nil }
}

var (
	pending  = ap.Summary{ApprovalStatus: ap.ApprovalPending}
	approved = ap.Summary{ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionNone, PlanHash: "plan"}
	pickedUp = ap.Summary{ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: ap.ExecutionPickedUp}
	down     = &aw.WireError{Code: ap.CodeLifecycleUnavailable, Message: "x"}
	notFound = &aw.WireError{Code: ap.CodeNotFound, Message: aw.MessageNotFound}
)

// requested is a request that Ask sent to f.
func requested(t *testing.T, f *fake) Request {
	t.Helper()
	r, _, err := Ask(t.Context(), f, "web-1", change, "load new config")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTicket(t *testing.T) {
	r := requested(t, &fake{})
	s := r.Ticket.String()
	if got, err := ParseTicket(s); err != nil || got != r.Ticket || len(s) != 25+1+64 {
		t.Fatalf("%q: %v, %v", s, got, err)
	}
	for _, bad := range []string{"", s[:25], s[1:], s[:len(s)-2], s + "00", s + " ", strings.Replace(s, ".", ":", 1), s[:26] + strings.Repeat("g", 64)} {
		if _, err := ParseTicket(bad); err == nil || len(bad) > 0 && strings.Contains(err.Error(), bad) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestNoSignatureIsNoLine(t *testing.T) {
	if _, _, err := sigwire.DecodeSigned(NoSignature); !sigwire.IsSigned(NoSignature) || err == nil {
		t.Fatalf("a gate would not refuse %q", NoSignature)
	}
}

// An ask with a lost answer is sent again as the same request.
func TestAsk(t *testing.T) {
	refuse := func(err error) func(int) error { return func(int) error { return err } }
	for name, c := range map[string]struct {
		ask   func(int) error
		tries int
		text  string
	}{
		"answered":    {nil, 1, ""},
		"answer lost": {func(n int) error { return []error{aw.ErrResponseLost, down, nil}[n-1] }, 3, ""},
		"down":        {refuse(sign.ErrUnreachable), 3, "the signer doesn't answer."},
		"queue full":  {refuse(&aw.WireError{Code: ap.CodeQueueFull, Message: "queue_full"}), 3, "too many requests are open at the signer. Nothing was asked. Tell the user."},
		"clock slow":  {refuse(&aw.WireError{Code: ap.CodeSubmitWindowClosed, Message: "submit_window_closed"}), 1, "this computer's clock and the signer's differ. Nothing was asked. Tell the user."},
		"clock fast":  {refuse(&aw.WireError{Code: ap.CodeSubmitWindowAhead, Message: "submit_window_ahead"}), 3, "this computer's clock and the signer's differ. Nothing was asked. Tell the user."},
		"too old":     {refuse(aw.ErrSignerIncompatible), 1, "this signer is too old for requests: the user must update it."},
		"revoked":     {refuse(notFound), 1, "this signer no longer accepts this login or machine. Tell the user."},
		"no access":   {refuse(fs.ErrPermission), 1, "this login may not use the signer's socket: the user must add it to the group sshgatesigner."},
		"not listed":  {refuse(&aw.WireError{Code: ap.CodeInvalidRequest, Message: "server_not_enrolled: x"}), 1, "this request was refused: server_not_enrolled: x"},
		"in process":  {refuse(&ap.Refusal{Name: ap.RefusalRequestLimit, Text: "x"}), 1, "this request was refused: request_limit: x"},
		"too long":    {refuse(fmt.Errorf("x: %w", &ap.CodeError{Code: ap.CodeRequestTooLarge, Field: "command", Msg: "is 4097 bytes"})), 1, "this request was refused: command is 4097 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &fake{ask: c.ask}
				start := time.Now()
				r, state, err := Ask(t.Context(), f, "web-1", change, "load new config")
				if len(f.asked) != c.tries || time.Since(start) != time.Duration(c.tries-1)*awayPause {
					t.Fatalf("%d tries in %v", len(f.asked), time.Since(start))
				}
				for _, a := range f.asked {
					if a != f.asked[0] {
						t.Errorf("another request: %+v", a)
					}
				}
				a := f.asked[0]
				if a.RequestID != r.Ticket.RequestID || a.ClaimTokenHash != ap.ClaimTokenHash(r.Ticket.Token) {
					t.Fatalf("MUTATION-EFFECT ticket-of-another-ask\n%+v, %+v", a, r.Ticket)
				}
				if c.text != "" {
					var u *Unsigned
					if !errors.As(err, &u) || u.Text != c.text || u.Open() || u.NoAnswer != (name == "down") {
						t.Fatalf("MUTATION-EFFECT wrong-text\n%+v", err)
					}
					return
				}
				if err != nil || state.Server != "web-1" || a.Server != "web-1" || a.Command != change || a.Reason != "load new config" {
					t.Fatalf("%+v, %+v, %v", a, state, err)
				}
				if _, err := aw.MarshalLocalRequest(aw.AskRequest{ApprovalProto: aw.Proto, Kind: aw.KindAsk, Ask: a}); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestAskNothing(t *testing.T) {
	for _, blank := range []string{"", " \t\n"} {
		f := &fake{}
		if _, _, err := Ask(t.Context(), f, "web-1", blank, "x"); err == nil || err.Error() != "the command is blank. Nothing was asked." || len(f.asked) != 0 {
			t.Fatalf("MUTATION-EFFECT blank-command-asked\n%q: %v, asked %+v", blank, err, f.asked)
		}
	}
}

func TestPickUpWithoutASignature(t *testing.T) {
	at := time.Date(2027, 1, 4, 14, 2, 21, 0, time.UTC)
	ended := func(s ap.ApprovalStatus) ap.Summary { return ap.Summary{ApprovalStatus: s, DecidedAt: &at} }
	run := func(e ap.ExecutionStatus, reason string) ap.Summary {
		return ap.Summary{ApprovalStatus: ap.ApprovalApproved, ExecutionStatus: e, NotExecutableReason: reason, DecidedAt: &at}
	}
	claim := func(s ap.ClaimStatus, reason string) *aw.ClaimAnswer {
		return &aw.ClaimAnswer{Status: s, Reason: reason}
	}
	for name, c := range map[string]struct {
		summary ap.Summary
		claim   *aw.ClaimAnswer
		state   ap.AskStatus
		text    string
	}{
		"denied":           {ended(ap.ApprovalDenied), nil, ap.AskDenied, "a person denied this. Don't ask again, also not in other words: ask the user."},
		"expired":          {ended(ap.ApprovalExpired), nil, ap.AskExpired, "nobody decided this. Nothing was signed. Tell the user."},
		"canceled":         {ended(ap.ApprovalCanceled), nil, ap.AskCanceled, "this request was taken back. Don't ask again by yourself: ask the user."},
		"lapsed":           {run(ap.ExecutionExpiredUnclaimed, ""), nil, ap.AskLapsed, "the approval of 14:02 UTC ran out before the pick-up. Nothing was signed. Ask again if it is still needed."},
		"lapsed at claim":  {run(ap.ExecutionNone, ""), claim(ap.ClaimExpired, ""), ap.AskLapsed, "the approval of 14:02 UTC ran out before the pick-up. Nothing was signed. Ask again if it is still needed."},
		"revoked at claim": {run(ap.ExecutionNone, ""), claim(ap.ClaimMaterializationError, ap.MintReasonRevoked), ap.AskRevoked, "this request was taken back. Don't ask again by yourself: ask the user."},
		"not signed":       {run(ap.ExecutionNone, ""), claim(ap.ClaimMaterializationError, ap.MintReasonSigningFailed), ap.AskFailed, "the signer couldn't do this. Nothing was signed. Tell the user."},
		"ended":            {run(ap.ExecutionPickedUp, ""), claim(ap.ClaimExpired, ""), ap.AskPickedUp, "this signature has ended. Check whether the command ran before you ask again."},
		"not ready":        {run(ap.ExecutionNone, ""), claim(ap.ClaimNotReady, ""), ap.AskApproved, "approved, but the signer isn't ready to sign yet."},
		"waiting":          {pending, nil, ap.AskWaiting, "still waiting for human approval."},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{wait: always(c.summary), claim: func(int) (aw.ClaimAnswer, error) { return *c.claim, nil }}
			signed, err := PickUp(t.Context(), f, Request{}, 0, nil)
			var u *Unsigned
			if !errors.As(err, &u) || u.State != c.state || u.Text != c.text || signed != (Signed{}) {
				t.Fatalf("%+v, %+v", signed, err)
			}
			if u.Open() != (name == "not ready" || name == "waiting") {
				t.Errorf("open: %t", u.Open())
			}
		})
	}
	for _, s := range []ap.AskStatus{ap.AskWaiting, ap.AskApproved, ap.AskPickedUp, ap.AskDenied, ap.AskExpired, ap.AskLapsed, ap.AskCanceled, ap.AskRevoked, ap.AskFailed} {
		if texts[s] == "" {
			t.Errorf("no text for %s", s)
		}
	}
}

func TestPickUpChecksTheLine(t *testing.T) {
	good := line(t, nil)
	r := requested(t, &fake{})
	for name, c := range map[string]struct {
		lines []string
		state ap.AskStatus
	}{
		"other_command": {[]string{line(t, func(p *sigwire.SigPayload) { p.Cmd = "reboot" })}, ""},
		"version_1":     {[]string{line(t, func(p *sigwire.SigPayload) { p.V, p.Ctx, p.Kid, p.User = 0, "", "", "" })}, ""},
		"two_lines":     {[]string{good, good}, ""},
		"line_break":    {[]string{good[:40] + "\n" + good[40:]}, ""},
		"text_behind":   {[]string{good + " reboot"}, ""},
		"plain_command": {[]string{change}, ""},
		"ended":         {[]string{line(t, func(p *sigwire.SigPayload) { p.TS, p.Exp = p.TS-91, p.Exp-91 })}, ap.AskPickedUp},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fake{wait: always(approved), claim: signatures(c.lines...)}
			signed, err := PickUp(t.Context(), f, r, 0, nil)
			var u *Unsigned
			if signed != (Signed{}) || !errors.As(err, &u) || u.State != c.state {
				t.Fatalf("MUTATION-EFFECT line-not-refused\n%+v, %v", signed, err)
			}
		})
	}
	t.Run("good", func(t *testing.T) {
		f := &fake{wait: always(approved), claim: signatures(good)}
		signed, err := PickUp(t.Context(), f, r, 0, nil)
		if err != nil || signed.Line != good || signed.Command != change || signed.Account != "deploy" {
			t.Fatalf("%+v, %v", signed, err)
		}
		if want := (named{r.Ticket.RequestID, "plan", r.Ticket.Token}); f.claimed != want {
			t.Errorf("MUTATION-EFFECT claim-of-another-request\n%+v, want %+v", f.claimed, want)
		}
		// 60 s, and 30 for a slow clock on the server.
		if left := time.Until(signed.Until); left < 80*time.Second || left > 90*time.Second {
			t.Errorf("MUTATION-EFFECT wrong-end\n%v left", left)
		}
	})
	t.Run("ticket_alone", func(t *testing.T) {
		other := line(t, func(p *sigwire.SigPayload) { p.Cmd = "reboot" })
		signed, err := PickUp(t.Context(), &fake{wait: always(pickedUp), claim: signatures(other)}, Request{Ticket: r.Ticket}, 0, nil)
		if err != nil || signed.Command != "reboot" {
			t.Fatalf("%+v, %v", signed, err)
		}
	})
}

func TestPickUpWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{wait: always(pending)}
		start := time.Now()
		_, err := PickUp(t.Context(), f, Request{}, 2*time.Minute, nil)
		var u *Unsigned
		if !errors.As(err, &u) || u.State != ap.AskWaiting {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 2*time.Minute || took < 119*time.Second || f.waited[0] != 55*time.Second || len(f.waited) != 3 {
			t.Errorf("took %v, calls %v", took, f.waited)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
		defer cancel()
		if _, err := PickUp(ctx, f, Request{}, 24*time.Hour, func() { t.Error("the signer was there") }); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("after its context: %v", err)
		}
	})
}

// The signer restarts during the wait, and the answer to the first pick-up is lost.
func TestPickUpOutlivesTheSigner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		good, told := line(t, nil), 0
		f := &fake{
			wait: func(n int, _ time.Duration) (ap.Summary, error) {
				switch n {
				case 1:
					return pending, nil
				case 2, 3, 4:
					return ap.Summary{}, []error{aw.ErrResponseLost, sign.ErrUnreachable, down}[n-2]
				case 5:
					return approved, nil
				}
				return pickedUp, nil
			},
			claim: func(n int) (aw.ClaimAnswer, error) {
				if n == 1 {
					return aw.ClaimAnswer{}, aw.ErrResponseLost
				}
				return signatures(good)(n)
			},
		}
		r := requested(t, f)
		start := time.Now()
		signed, err := PickUp(t.Context(), f, r, 24*time.Hour, func() { told++ })
		if err != nil || signed.Line != good || told != 1 || f.claims != 2 {
			t.Fatalf("%+v, %v, told %d times, %d claims", signed, err, told, f.claims)
		}
		if took := time.Since(start); took != 55*time.Second+pause+4*awayPause {
			t.Errorf("took %v", took)
		}
	})
}

// Nobody waits for a signer that is gone. One that answers now and then, or only
// says that it has the request, is not gone.
func TestPickUpWhileTheSignerIsAway(t *testing.T) {
	for name, c := range map[string]struct {
		answers    map[int]ap.Summary // to the nth wait; the others fail, and the next is 5 s later
		wait       time.Duration
		ticketOnly bool
		told       int
		line       bool
		took       time.Duration
	}{
		"one_look":        {nil, 0, false, 0, false, 0},
		"gone":            {nil, time.Hour, true, 1, false, awayLimit},
		"now_and_then":    {map[int]ap.Summary{110: pending, 220: approved}, time.Hour, true, 1, true, 218*awayPause + 55*time.Second + pause},
		"has_the_request": {map[int]ap.Summary{220: approved}, time.Hour, false, 1, true, 219 * awayPause},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &fake{
					wait: func(n int, _ time.Duration) (ap.Summary, error) {
						if s, ok := c.answers[n]; ok {
							return s, nil
						}
						return ap.Summary{}, down
					},
					claim: func(int) (aw.ClaimAnswer, error) { return signatures(line(t, nil))(1) },
				}
				r := requested(t, f)
				if c.ticketOnly {
					r = Request{Ticket: r.Ticket}
				}
				told, start := 0, time.Now()
				_, err := PickUp(t.Context(), f, r, c.wait, func() { told++ })
				if told != c.told {
					t.Errorf("MUTATION-EFFECT told-to-try-again\n%d times, want %d", told, c.told)
				}
				if took := time.Since(start); took != c.took || (err == nil) != c.line {
					t.Fatalf("MUTATION-EFFECT waited-too-long-or-not-enough\n%v, want %v: %v", took, c.took, err)
				}
				var u *Unsigned
				text := noAnswer
				if c.took == awayLimit {
					text = longGone
				}
				if !c.line && (!errors.As(err, &u) || !u.NoAnswer || u.Open() || u.Text != text) {
					t.Errorf("error %+v", err)
				}
			})
		})
	}
}

func TestPickUpAsARevokedMachine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{
			ask: func(n int) error {
				if n > 3 {
					return notFound
				}
				return nil
			},
			wait: func(int, time.Duration) (ap.Summary, error) { return ap.Summary{}, down },
		}
		r := requested(t, f)
		_, err := PickUp(t.Context(), f, r, time.Hour, nil)
		if err == nil || err.Error() != notAccepted {
			t.Fatalf("MUTATION-EFFECT revoked-not-seen\n%v", err)
		}
		if len(f.asked) != 4 || f.asked[3] != f.asked[0] {
			t.Errorf("asked %+v", f.asked)
		}

		// A signer that lost its data says so to the wait. Its answer to the late ask
		// is about the clock.
		f = &fake{
			ask: func(n int) error {
				if n > 1 {
					return &aw.WireError{Code: ap.CodeSubmitWindowClosed, Message: "submit_window_closed"}
				}
				return nil
			},
			wait: func(n int, _ time.Duration) (ap.Summary, error) { return ap.Summary{}, []error{down, notFound}[n-1] },
		}
		if _, err := PickUp(t.Context(), f, requested(t, f), time.Hour, nil); err == nil || err.Error() != unknownTicket {
			t.Errorf("without its data: %v", err)
		}
	})
}

func TestPickUpRefused(t *testing.T) {
	for want, answer := range map[string]error{
		unknownTicket: notFound,
		noAnswer:      sign.ErrUnreachable,
		"this signer is too old for requests: the user must update it.": aw.ErrSignerIncompatible,
	} {
		f := &fake{wait: func(int, time.Duration) (ap.Summary, error) { return ap.Summary{}, answer }}
		if _, err := PickUp(t.Context(), f, Request{}, 0, nil); err == nil || err.Error() != want {
			t.Errorf("%v: %v", answer, err)
		}
	}
	f := &fake{wait: always(approved), claim: func(int) (aw.ClaimAnswer, error) {
		return aw.ClaimAnswer{}, &aw.WireError{Code: ap.CodeInvalidClaim, Message: "x"}
	}}
	if _, err := PickUp(t.Context(), f, Request{}, time.Hour, nil); err == nil || err.Error() != unknownTicket {
		t.Errorf("wrong token: %v", err)
	}
}

func TestCancel(t *testing.T) {
	ticket := requested(t, &fake{}).Ticket
	soon, past := time.Now().Add(time.Minute), time.Now().Add(-time.Minute)
	for _, c := range []struct {
		state ap.AskState
		text  string
	}{
		{ap.AskState{State: ap.AskCanceled}, "taken back. Nothing was signed."},
		{ap.AskState{State: ap.AskRevoked}, "taken back. Nothing was signed."},
		{ap.AskState{State: ap.AskPickedUp, Until: &soon}, "too late: it was picked up. The signed line can still run once, until " + soon.UTC().Format("15:04:05") + " UTC."},
		{ap.AskState{State: ap.AskPickedUp, Until: &past}, texts[ap.AskPickedUp]},
		{ap.AskState{State: ap.AskDenied}, texts[ap.AskDenied]},
	} {
		f := &fake{cancel: func() (ap.AskState, error) { return c.state, nil }}
		state, text, err := Cancel(t.Context(), f, ticket)
		if err != nil || state != c.state || text != c.text {
			t.Errorf("%s: %q, %v", c.state.State, text, err)
		}
		if want := (named{id: ticket.RequestID, token: ticket.Token}); f.canceled != want {
			t.Fatalf("MUTATION-EFFECT cancel-of-another-request\n%+v, want %+v", f.canceled, want)
		}
	}
	for want, answer := range map[string]error{unknownTicket: notFound, noAnswer: down} {
		if _, _, err := Cancel(t.Context(), &fake{cancel: func() (ap.AskState, error) { return ap.AskState{}, answer }}, Ticket{}); err == nil || err.Error() != want {
			t.Errorf("%v: %v", answer, err)
		}
	}
}
