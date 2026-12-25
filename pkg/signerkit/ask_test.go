package signerkit

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/srcmut"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	redactrules "github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const askedCommand = "systemctl restart nginx"

// askRequest is the n-th ask. For one that is stored it is the same request again.
func (h *listHarness) askRequest(n int, server string) aw.AskRequest {
	until := h.clock.Wall().Add(time.Minute)
	if rec, err := h.store.Load(ap.RecordKey(st.PrincipalA, st.ID(n))); err == nil {
		until = rec.Header.SubmitNotAfter
	}
	return aw.AskRequest{ApprovalProto: 1, Kind: aw.KindAsk, Ask: aw.Ask{
		RequestID: st.ID(n), ClaimTokenHash: ap.ClaimTokenHash(st.Token(st.ID(n))), Server: server,
		Command: askedCommand, Reason: "load new config", SubmitNotAfter: until,
	}}
}

func cancelRequest(n int) aw.CancelAskRequest {
	token := st.Token(st.ID(n))
	return aw.CancelAskRequest{ApprovalProto: 1, Kind: aw.KindCancelAsk, RequestID: st.ID(n), ClaimToken: hex.EncodeToString(token[:])}
}

// send is one request of the login uid on the socket path.
func (h *listHarness) send(uid uint32, request any) string {
	h.t.Helper()
	conn := &dispatchConn{Reader: bytes.NewReader(approvalRequestFrame(h.t, request))}
	h.must(h.service.HandleSignRequestWithPeer(context.Background(), conn, &PeerCredentials{UID: uid}))
	return conn.String()
}

// call is send for a request whose answer is known: code, or none for a good one.
func (h *listHarness) call(uid uint32, kind string, request any, code ap.Code) aw.Response {
	h.t.Helper()
	return approvalResponse(h.t, kind, []byte(h.send(uid, request)), code)
}

func accepted(answer string) bool { return strings.Contains(answer, `"ok":true`) }

func (h *listHarness) ask(n int, server string) ap.AskState {
	h.t.Helper()
	return *h.call(1000, aw.KindAsk, h.askRequest(n, server), "").Ask
}

func (h *listHarness) cancelAsk(n int) ap.AskState {
	h.t.Helper()
	return *h.call(1000, aw.KindCancelAsk, cancelRequest(n), "").Ask
}

// pickUp waits and claims with what an agent has: its ticket.
func (h *listHarness) pickUp(n int) aw.ClaimAnswer {
	h.t.Helper()
	waited := h.call(1000, aw.KindWait, aw.WaitRequest{ApprovalProto: 1, Kind: aw.KindWait, RequestIDs: []string{st.ID(n)}}, "")
	return *h.call(1000, aw.KindClaim, h.claimRequest(n, waited.Summaries[0].PlanHash), "").Claim
}

func (h *listHarness) claimRequest(n int, planHash string) aw.ClaimRequest {
	token := st.Token(st.ID(n))
	return aw.ClaimRequest{ApprovalProto: 1, Kind: aw.KindClaim, RequestID: st.ID(n), ClaimToken: hex.EncodeToString(token[:]), PlanHash: planHash}
}

func (h *listHarness) wantAsk(got ap.AskState, state ap.AskStatus, until time.Time) {
	h.t.Helper()
	if got.State != state || (got.Until == nil) != until.IsZero() || got.Until != nil && !got.Until.Equal(until) {
		h.t.Fatalf("state %+v, want %s until %s", got, state, until)
	}
	if got.Server != "web-1" || got.Account != "deploy" {
		h.t.Fatalf("state %+v names another server", got)
	}
}

// From the ask to a signature that a gate takes. The agent gives a name, also in
// other letters; the rest comes from the list.
func TestAsk(t *testing.T) {
	t.Parallel()
	server := webServer
	server.Host, server.Port = "10.0.0.7", 2222
	withList(t, true, []ap.ServerEntry{server, dbServer}, func(t *testing.T, h *listHarness) {
		asked := h.clock.Wall()
		h.wantAsk(h.ask(1, "WEB-1"), ap.AskWaiting, asked.Add(time.Hour))
		target := h.record(1).Payload.Plan.CommandJob.Steps[0].Target
		if want := (ap.RouteSnapshot{ServerAlias: "web-1", ResolvedHost: "10.0.0.7", ResolvedPort: 2222, ResolvedUser: "deploy", TrustedHostFingerprint: server.Fingerprints[0]}); target != want {
			t.Fatalf("target %+v, want %+v", target, want)
		}
		h.settle()
		h.approve(1)
		decided := h.record(1).Header.Decision.DecidedAt
		h.wantAsk(h.ask(1, "WEB-1"), ap.AskApproved, decided.Add(15*time.Minute))

		h.clock.Advance(14 * time.Minute)
		claim := h.pickUp(1)
		if claim.Status != ap.ClaimSignatures || len(claim.Signatures) != 1 {
			t.Fatalf("claim %+v", claim)
		}
		_, payload, err := sigwire.DecodeSigned(claim.Signatures[0])
		h.must(err)
		signed := h.clock.Wall().Truncate(time.Second)
		if payload.Cmd != askedCommand || payload.Host != server.Fingerprints[0] || payload.TS != signed.Unix() || payload.Exp != signed.Unix()+60 {
			t.Fatalf("payload %+v", payload)
		}
		if again := h.pickUp(1); !slices.Equal(again.Signatures, claim.Signatures) {
			t.Fatal("a second pickup got another line")
		}
		h.wantAsk(h.ask(1, "WEB-1"), ap.AskPickedUp, signed.Add(90*time.Second))
	})
}

// Each rule refuses alone, stores nothing and leaves one audit row.
func TestAskRefusals(t *testing.T) {
	t.Parallel()
	mirror := newServer("mirror")
	mirror.ReadOnly = true
	for name, c := range map[string]struct {
		change  func(*listHarness, *aw.AskRequest)
		code    ap.Code
		refusal string
	}{
		"list off":          {func(h *listHarness, _ *aw.AskRequest) { h.save(false, bothServers...) }, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"list unusable":     {func(h *listHarness, _ *aw.AskRequest) { h.breakList(); h.list.Reload() }, ap.CodeInvalidRequest, ap.RefusalListUnusable},
		"unknown name":      {func(_ *listHarness, a *aw.AskRequest) { a.Server = "web1" }, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"address as name":   {func(_ *listHarness, a *aw.AskRequest) { a.Server = webServer.Host }, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"read-only server":  {func(_ *listHarness, a *aw.AskRequest) { a.Server = "mirror" }, ap.CodeInvalidRequest, ap.RefusalServerReadOnly},
		"secret in command": {func(_ *listHarness, a *aw.AskRequest) { a.Command = `APP_TOKEN="$(reboot)" true` }, ap.CodeInvalidRequest, ap.RefusalRequestSecret},
		"secret in reason":  {func(_ *listHarness, a *aw.AskRequest) { a.Reason = "password=hunter2hunter2" }, ap.CodeInvalidRequest, ap.RefusalRequestSecret},
		"gate's own verb":   {func(_ *listHarness, a *aw.AskRequest) { a.Command = "SSHGATE_REVOKE" }, ap.CodeReservedVerb, ""},
		"too late":          {func(h *listHarness, _ *aw.AskRequest) { h.clock.Advance(2 * time.Minute) }, ap.CodeSubmitWindowClosed, ""},
		"login not allowed": {func(h *listHarness, _ *aw.AskRequest) { h.runtime.config.AllowedUIDs = []uint32{1001} }, ap.CodeNotFound, ""},
	} {
		t.Run(name, func(t *testing.T) {
			withList(t, true, []ap.ServerEntry{webServer, mirror}, func(t *testing.T, h *listHarness) {
				h.service.daemon.RedactRules = redactrules.Combined()
				request := h.askRequest(1, "web-1")
				c.change(h, &request)
				got := h.send(1000, request)
				if accepted(got) {
					t.Log(got)
					srcmut.Effect(t, "ask-not-refused")
					return
				}
				answer := approvalResponse(t, aw.KindAsk, []byte(got), c.code)
				if refusal, _ := ap.ParseRefusal(answer.Error.Message); refusal != c.refusal {
					t.Fatalf("refused with %q, want %q", answer.Error.Message, c.refusal)
				}
				row := c.refusal
				if row == "" {
					row = string(c.code)
				}
				if rows := h.audits(""); len(rows) != 1 || rows[0].Approval.Transition != "refused{"+row+"}" || rows[0].Approval.RequestID != st.ID(1) {
					t.Fatalf("audit rows %+v", rows)
				}
				if _, err := h.store.Load(ap.RecordKey(st.PrincipalA, st.ID(1))); err == nil {
					t.Fatal("stored")
				}
			})
		})
	}
}

// A request rests on the list as its card showed it, until the pickup.
func TestAskEndsWithTheList(t *testing.T) {
	t.Parallel()
	readOnly := webServer
	readOnly.ReadOnly = true
	for name, change := range map[string]func(*listHarness){
		"removed":              func(h *listHarness) { _, err := h.engine().RemoveServer(webServer, st.Operator); h.must(err) },
		"removed, not swept":   func(h *listHarness) { h.save(true, dbServer) },
		"another account":      func(h *listHarness) { h.save(true, moved(webServer, "root"), dbServer) },
		"read-only by now":     func(h *listHarness) { h.save(true, readOnly, dbServer) },
		"no longer in force":   func(h *listHarness) { h.save(false, bothServers...) },
		"another server there": func(h *listHarness) { h.save(true, renamed(dbServer, "web-1")) },
	} {
		t.Run(name, func(t *testing.T) {
			withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
				h.ask(1, "web-1") // stays undecided
				h.ask(2, "web-1")
				h.settle()
				h.approve(2)
				change(h)
				if name == "removed" {
					h.wantAsk(h.ask(1, "web-1"), ap.AskCanceled, time.Time{})
					h.wantAsk(h.ask(2, "web-1"), ap.AskRevoked, time.Time{})
				}
				if got := h.pickUp(2); got.Status != ap.ClaimMaterializationError || len(got.Signatures) != 0 {
					t.Fatalf("pickup %+v", got)
				}
				h.wantAsk(h.ask(2, "web-1"), ap.AskRevoked, time.Time{})
				if h.signer.calls != 0 {
					t.Fatalf("%d signatures", h.signer.calls)
				}
			})
		})
	}
}

func renamed(e ap.ServerEntry, name string) ap.ServerEntry {
	e.Name = name
	return e
}

// A lost answer is asked for again with the same request. It stays one request
// with one card, and only a different one with its ID is refused.
func TestAskAgain(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		request := h.askRequest(1, "web-1")
		first := *h.call(1000, aw.KindAsk, request, "").Ask
		h.settle()
		sent := h.cards.sent
		h.clock.Advance(10 * time.Minute) // past submit_not_after
		if again := *h.call(1000, aw.KindAsk, request, "").Ask; again.State != first.State || !again.Until.Equal(*first.Until) {
			t.Fatalf("again %+v, first %+v", again, first)
		}
		h.settle()
		if h.cards.sent != sent || len(h.audits(ap.EventSubmitted)) != 1 {
			t.Fatalf("%d messages, %d before; %d rows", h.cards.sent, sent, len(h.audits(ap.EventSubmitted)))
		}
		for name, change := range map[string]func(*aw.AskRequest){
			"command": func(a *aw.AskRequest) { a.Command = "reboot" },
			"server":  func(a *aw.AskRequest) { a.Server = "db-1" },
			"reason":  func(a *aw.AskRequest) { a.Reason = "another one" },
			"ticket":  func(a *aw.AskRequest) { a.ClaimTokenHash = strings.Repeat("a", 64) },
		} {
			other := request
			change(&other)
			got := h.send(1000, other)
			if accepted(got) {
				t.Logf("another %s: %s", name, got)
				srcmut.Effect(t, "another-ask-under-the-id")
				return
			}
			approvalResponse(t, aw.KindAsk, []byte(got), ap.CodeConflict)
		}
		h.registerBoth()
		h.submit(h.job(2, "web-1"), h.transfer(3))
		h.call(1000, aw.KindAsk, h.askRequest(2, "web-1"), ap.CodeConflict)

		// The list no longer has the server: the agent still learns what became of
		// its request.
		_, err := h.engine().RemoveServer(webServer, st.Operator)
		h.must(err)
		if got := h.send(1000, request); !strings.Contains(got, `"state":"canceled"`) {
			t.Log(got)
			srcmut.Effect(t, "asked-again-reads-the-new-list")
			return
		}
		h.settle()
		for n := 1; n <= 2; n++ {
			if _, err := h.engine().Shed(st.PrincipalA, st.ID(n), true); err != nil || !h.record(n).Header.Shed {
				t.Fatalf("%d not shed: %v", n, err)
			}
		}
		if got := *h.call(1000, aw.KindAsk, request, "").Ask; got.State != ap.AskCanceled || got.Server != "" {
			t.Fatalf("after the shed: %+v", got)
		}
		other := request
		other.ClaimTokenHash = strings.Repeat("a", 64)
		for name, ask := range map[string]aw.AskRequest{"another ticket": other, "a job of a program": h.askRequest(2, "web-1")} {
			got := h.send(1000, ask)
			if accepted(got) {
				t.Logf("%s after the shed: %s", name, got)
				srcmut.Effect(t, "another-ask-after-the-shed")
				return
			}
			approvalResponse(t, aw.KindAsk, []byte(got), ap.CodeConflict)
		}
		// Not a command job at all.
		h.call(1000, aw.KindAsk, h.askRequest(3, "web-1"), ap.CodeConflict)
	})
}

// The login and the ticket together own a request.
func TestAskNeedsLoginAndTicket(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.ask(1, "web-1")
		h.submit(h.job(2, "web-1"))
		h.approve(1)
		planHash := h.record(1).Header.PlanHash
		wrong := cancelRequest(3)
		wrong.RequestID = st.ID(1)

		h.call(1001, aw.KindWait, aw.WaitRequest{ApprovalProto: 1, Kind: aw.KindWait, RequestIDs: []string{st.ID(1)}}, ap.CodeNotFound)
		h.call(1001, aw.KindClaim, h.claimRequest(1, planHash), ap.CodeNotFound)
		h.call(1001, aw.KindCancelAsk, cancelRequest(1), ap.CodeNotFound)
		h.call(1000, aw.KindCancelAsk, cancelRequest(3), ap.CodeNotFound) // never asked
		refused := len(h.audits("refused"))
		for name, request := range map[string]aw.CancelAskRequest{"another ticket": wrong, "a job of a program": cancelRequest(2)} {
			got := h.send(1000, request)
			if accepted(got) {
				t.Logf("%s: %s", name, got)
				srcmut.Effect(t, "canceled-without-the-ticket")
				return
			}
			approvalResponse(t, aw.KindCancelAsk, []byte(got), ap.CodeInvalidClaim)
		}
		h.settle()
		// Each of the two is noted once, in its record.
		if noted, rows := len(h.audits(ap.EventInvalidClaim)), len(h.audits("refused")); noted != 2 || rows != refused {
			t.Logf("%d notes, %d more refusals", noted, rows-refused)
			srcmut.Effect(t, "cancel-noted-twice")
			return
		}
		if d := h.record(2).Header.Decision; d != nil {
			t.Fatalf("the job is %s", d.Status)
		}
		if got := h.pickUp(1); got.Status != ap.ClaimSignatures {
			t.Fatalf("the right ticket: %+v", got)
		}
		// The same ID of another login is another request.
		if got := *h.call(1001, aw.KindAsk, h.askRequest(1, "web-1"), "").Ask; got.State != ap.AskWaiting {
			t.Fatalf("another login: %+v", got)
		}
	})
}

func TestCancelAsk(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		for n := 1; n <= 3; n++ {
			h.ask(n, "web-1")
		}
		h.settle()
		h.approve(2, 3)
		if got := h.pickUp(3); got.Status != ap.ClaimSignatures {
			t.Fatalf("pickup %+v", got)
		}
		ends := h.clock.Wall().Truncate(time.Second).Add(90 * time.Second)
		for range 2 { // again changes nothing
			h.wantAsk(h.cancelAsk(1), ap.AskCanceled, time.Time{})
			h.wantAsk(h.cancelAsk(2), ap.AskRevoked, time.Time{})
			h.wantAsk(h.cancelAsk(3), ap.AskPickedUp, ends)
		}
		if d := h.record(1).Header.Decision; d.TerminalReason != ap.CanceledByAgent || d.DecidedBy != ap.DecidedByRequester {
			t.Fatalf("decision %+v", d)
		}
		for n, want := range map[int]ap.ClaimStatus{2: ap.ClaimMaterializationError, 3: ap.ClaimExpired} {
			if got := h.pickUp(n); got.Status != want || len(got.Signatures) != 0 {
				t.Fatalf("pickup %d after the cancel: %+v", n, got)
			}
		}
		if h.signer.calls != 1 {
			t.Fatalf("%d signatures", h.signer.calls)
		}
	})
}

// A live grant signs for a program of the login. An ask still goes to a person.
func TestAskUsesNoGrant(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.grant(1, "web-1"))
		h.approve(1)
		h.submit(h.job(2, "web-1"))
		if h.record(2).Header.Decision == nil {
			t.Fatal("the grant doesn't work at all")
		}
		if got := h.ask(3, "web-1"); got.State != ap.AskWaiting {
			t.Fatalf("under a grant: %+v", got)
		}
	})
}

// However many programs of a login ask at once, ten get in, and taking requests
// back makes no room. Another login has its own.
func TestAskLimit(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		answers := make([]string, 21)
		requests := make([]aw.AskRequest, 21)
		var all sync.WaitGroup
		for n := 1; n <= 20; n++ {
			requests[n] = h.askRequest(n, "web-1")
			conn := &dispatchConn{Reader: bytes.NewReader(approvalRequestFrame(t, requests[n]))}
			all.Go(func() {
				if err := h.service.HandleSignRequestWithPeer(context.Background(), conn, &PeerCredentials{UID: 1000}); err != nil {
					t.Error(err)
				}
				answers[n] = conn.String()
			})
		}
		all.Wait()
		var in []int
		left := 0
		for n := 1; n <= 20; n++ {
			if accepted(answers[n]) {
				in = append(in, n)
			} else {
				left = n
				answer := approvalResponse(t, aw.KindAsk, []byte(answers[n]), ap.CodeInvalidRequest)
				if name, _ := ap.ParseRefusal(answer.Error.Message); name != ap.RefusalRequestLimit {
					t.Fatalf("refused with %q", answer.Error.Message)
				}
			}
		}
		if len(in) != 10 {
			t.Logf("%d of 20 asks got in", len(in))
			srcmut.Effect(t, "ask-limit")
			return
		}

		full := func(when string) {
			t.Helper()
			for _, n := range in {
				if got := h.send(1000, requests[n]); !accepted(got) {
					t.Logf("%s: %s", when, got)
					srcmut.Effect(t, "asked-again-counts")
					t.FailNow()
				}
			}
			h.call(1000, aw.KindAsk, h.askRequest(left, "web-1"), ap.CodeInvalidRequest)
		}
		full("at once")
		h.submit(h.job(30, "web-1")) // a program's request needs no room here
		for _, n := range in {
			h.cancelAsk(n)
		}
		full("after the cancels")
		h.restart()
		full("after a restart")

		if got := h.send(1001, h.askRequest(1, "web-1")); !accepted(got) {
			t.Log(got)
			srcmut.Effect(t, "limit-of-another-login")
			return
		}
		h.clock.Advance(10 * time.Minute)
		h.ask(left, "web-1")
	})
}

// An older client asks for the list of its requests, and refuses a whole page
// that holds a coordinator it doesn't know.
func TestListOmitsAsks(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.ask(1, "web-1")
		h.submit(h.job(2, "web-1"))
		h.ask(3, "web-1")
		page := h.call(1000, aw.KindList, aw.ListRequest{ApprovalProto: 1, Kind: aw.KindList, Limit: 1}, "")
		if len(page.Summaries) != 1 || page.Summaries[0].RequestID != st.ID(2) || page.NextCursor != "" {
			t.Logf("page %+v", page)
			srcmut.Effect(t, "ask-on-the-old-list")
		}
	})
}

// The address on a card comes from the list, so an ordinary submit can't claim
// to be an agent's request.
func TestSubmitTakesNoAsk(t *testing.T) {
	t.Parallel()
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		draft := h.job(1, "web-1")
		draft.Coordinator = ap.CoordinatorAgent
		draft.CommandJob.MaxOutputBytes = 0
		h.must(draft.Validate())
		answer := h.answered(aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: draft})
		approvalResponse(t, aw.KindSubmit, []byte(answer), ap.CodeInvalidRequest)
		if _, err := h.store.Load(ap.RecordKey(st.PrincipalA, st.ID(1))); err == nil {
			t.Fatal("stored")
		}
	})
}
