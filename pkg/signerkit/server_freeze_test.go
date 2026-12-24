package signerkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

// listed is a list entry for the host that st.Route(host) reaches.
func listed(name, account, host string) ap.ServerEntry {
	return ap.ServerEntry{Name: name, Account: account, Host: host + ".example.net", Port: 22, Fingerprints: []string{st.Fingerprint(host)}}
}

func viewOf(on bool, entries ...ap.ServerEntry) lc.ServerView {
	return lc.ServerView{List: serverlist.List{On: on, Entries: entries}}
}

func requireRefusal(t *testing.T, err error, name string, parts ...string) {
	t.Helper()
	var refusal *ap.Refusal
	if !errors.As(err, &refusal) || refusal.Name != name {
		t.Fatalf("error %v, want the refusal %s", err, name)
	}
	for _, part := range parts {
		if !strings.Contains(refusal.Text, part) {
			t.Fatalf("refusal %q doesn't say %q", refusal.Text, part)
		}
	}
}

func transferDraft() ap.ApprovalDraft {
	d := st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("true", 60))
	d.Kind, d.CommandJob = ap.KindTransfer, nil
	d.Transfer = &ap.Transfer{
		Source:      ap.TransferEndpoint{Target: st.Route("web-1"), Path: "/a"},
		Destination: ap.TransferEndpoint{Target: st.Route("db-1"), Path: "/b"},
	}
	return d
}

func TestFreezeServers(t *testing.T) {
	t.Parallel()
	step := func(route ap.Route, alias, command string) st.StepSpec {
		return st.StepSpec{Route: route, Alias: alias, Command: command, TTL: 60}
	}
	job := func(steps ...st.StepSpec) ap.ApprovalDraft {
		return st.JobDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, steps...)
	}
	web := step(ap.RouteSignedWrite, "web-1", "touch /tmp/a")
	grant := st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0)
	webEntry, dbEntry := listed("web-1", "deploy", "web-1"), listed("db-1", "deploy", "db-1")
	readOnly := webEntry
	readOnly.ReadOnly = true

	for _, c := range []struct {
		name    string
		draft   ap.ApprovalDraft
		view    lc.ServerView
		want    []ap.CheckedServer
		refusal string
		says    string
	}{
		{name: "rule off", draft: job(web), view: viewOf(false)},
		{name: "rule off, another server's name", draft: job(web), view: viewOf(false, listed("web-1", "deploy", "db-1"))},
		{name: "listed", draft: st.AtPickup(job(web)), view: viewOf(true, webEntry, dbEntry), want: []ap.CheckedServer{{Step: 1, Names: []string{"web-1"}}}},
		{name: "listed as read-only", draft: st.AtPickup(job(web)), view: viewOf(true, readOnly), want: []ap.CheckedServer{{Step: 1, Names: []string{"web-1"}, ReadOnly: true}}},
		{name: "listed under another name", draft: st.AtPickup(job(web)), view: viewOf(true, listed("production", "deploy", "web-1")), want: []ap.CheckedServer{{Step: 1, Names: []string{"production"}, CalledAs: "web-1"}}},
		{name: "another server's name", draft: st.AtPickup(job(web)), view: viewOf(true, listed("web-1", "deploy", "db-1")), refusal: ap.RefusalNameMismatch, says: "web-1"},
		{name: "empty list", draft: st.AtPickup(job(web)), view: viewOf(true), refusal: ap.RefusalNotEnrolled, says: "web-1"},
		{name: "one of two steps", draft: st.AtPickup(job(web, step(ap.RouteSignedWrite, "db-1", "true"))), view: viewOf(true, webEntry), refusal: ap.RefusalNotEnrolled, says: "db-1"},
		{name: "an unsigned read beside it", draft: st.AtPickup(job(step(ap.RouteUnsignedRead, "db-1", "ls"), web)), view: viewOf(true, webEntry), want: []ap.CheckedServer{{Step: 2, Names: []string{"web-1"}}}},
		{name: "another account, signature names it", draft: st.AtPickup(job(web)), view: viewOf(true, listed("web-root", "root", "web-1")), refusal: ap.RefusalNotEnrolled, says: "web-1"},
		{name: "another account, signature names none", draft: job(web), view: viewOf(true, listed("web-root", "root", "web-1")), want: []ap.CheckedServer{{Step: 1, Names: []string{"web-root"}, CalledAs: "web-1"}}},
		{name: "gate removal", draft: st.AtPickup(job(step(ap.RouteSignedAdmin, "web-1", "SSHGATE_REVOKE"))), view: viewOf(true), want: []ap.CheckedServer{{Step: 1, Names: []string{}, CalledAs: "web-1"}}},
		{name: "grant", draft: grant, view: viewOf(true, webEntry), want: []ap.CheckedServer{{Names: []string{"web-1"}}}},
		{name: "grant for another account", draft: grant, view: viewOf(true, listed("web-root", "root", "web-1")), refusal: ap.RefusalNotEnrolled, says: "web-1"},
		{name: "older client's grant", draft: st.OlderClient(grant), view: viewOf(true, listed("web-root", "root", "web-1")), want: []ap.CheckedServer{{Names: []string{"web-root"}, CalledAs: "web-1"}}},
		{name: "transfer", draft: transferDraft(), view: viewOf(true, webEntry, dbEntry), want: []ap.CheckedServer{{Step: 1, Names: []string{"web-1"}}, {Step: 2, Names: []string{"db-1"}}}},
		{name: "transfer, source missing", draft: transferDraft(), view: viewOf(true, dbEntry), refusal: ap.RefusalNotEnrolled, says: "web-1"},
		{name: "transfer, destination missing", draft: transferDraft(), view: viewOf(true, webEntry), refusal: ap.RefusalNotEnrolled, says: "db-1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var in ap.FreezeInputs
			err := FreezeServers(c.draft, c.view, nil, &in)
			if c.refusal != "" {
				requireRefusal(t, err, c.refusal, c.says)
				if in.ServerCheck != nil {
					t.Fatal("a refused request got a check")
				}
				return
			}
			if err != nil || in.EnrollServers != nil {
				t.Fatalf("inputs %+v, %v", in, err)
			}
			if c.want == nil {
				if in.ServerCheck != nil {
					t.Fatalf("a check while the rule is off: %+v", in.ServerCheck)
				}
				return
			}
			if in.ServerCheck == nil || !reflect.DeepEqual(in.ServerCheck.Targets, c.want) || in.ServerCheck.Digest == "" {
				t.Fatalf("check %+v, want %+v", in.ServerCheck, c.want)
			}
		})
	}
}

func TestFreezeServersEnrollment(t *testing.T) {
	t.Parallel()
	draft := st.EnrollDraft(st.ID(1), st.T0, true, "web-1", "db-1")
	web := draft.EnrollServers.Servers[0].ServerEntry

	var in ap.FreezeInputs
	if err := FreezeServers(draft, viewOf(false), nil, &in); err != nil {
		t.Fatal(err)
	}
	if in.ServerCheck != nil || !reflect.DeepEqual(in.EnrollServers, st.EnrollCard(*draft.EnrollServers)) {
		t.Fatalf("card %+v, check %+v", in.EnrollServers, in.ServerCheck)
	}

	t.Run("transfer keys", func(t *testing.T) {
		asked := map[string]bool{}
		keys := func(fingerprint, account string) (serverlist.XferKeys, bool) {
			asked[fingerprint] = true
			return serverlist.XferKeys{Label: "old-label", BoxPub: "box k1", IDPub: "id k1"}, fingerprint == web.Fingerprints[0] && account == web.Account
		}
		var in ap.FreezeInputs
		if err := FreezeServers(draft, viewOf(false), keys, &in); err != nil {
			t.Fatal(err)
		}
		effect := in.EnrollServers.Servers[0].Effect
		if !asked[web.Fingerprints[0]] || effect.XferKeys != ap.XferUses || effect.UsesBoxPub != "box k1" {
			t.Fatalf("the card doesn't name the keys in use: %+v", effect)
		}
	})

	t.Run("hints", func(t *testing.T) {
		view := viewOf(false)
		view.Recent = []serverlist.Target{{Name: "old-1", Account: "deploy", Fingerprint: st.Fingerprint("old-1")}}
		view.Open = []serverlist.OpenRecord{
			{Targets: []serverlist.Target{{Name: "old-1", Account: "deploy", Fingerprint: st.Fingerprint("old-1")}}},
			{Grant: true, Targets: []serverlist.Target{{Name: "old-1", Account: "deploy", Fingerprint: st.Fingerprint("old-1")}}},
		}
		var in ap.FreezeInputs
		if err := FreezeServers(draft, view, nil, &in); err != nil {
			t.Fatal(err)
		}
		card := in.EnrollServers
		if !slices.Equal(card.StopsWorking, []string{"old-1"}) || card.EndsGrants != 1 || card.EndsRequests != 1 || !slices.Equal(card.EndsNames, []string{"old-1"}) {
			t.Fatalf("the card doesn't say what stops and what ends: %+v", card)
		}
	})

	t.Run("nothing to approve", func(t *testing.T) {
		var in ap.FreezeInputs
		same := st.EnrollDraft(st.ID(1), st.T0, false, "web-1")
		requireRefusal(t, FreezeServers(same, viewOf(true, web), nil, &in), ap.RefusalEnroll, "web-1")
		if in.EnrollServers != nil {
			t.Fatal("a refused enrollment got a card")
		}
	})
}

// The list is asked before anything else, so that a wrong server is refused as
// what it is, and both of its answers end up in the plan.
func TestLocalFreezerAsksTheServerList(t *testing.T) {
	t.Parallel()
	service, transfer := adapterTransfer(t, st.T0)
	freeze := func(d ap.ApprovalDraft, v lc.ServerView) (ap.ApprovalPlanV1, error) {
		return service.ApprovalFreezer(time.Hour).Freeze(context.Background(), d, st.PrincipalA, "", st.T0, v)
	}
	web, db := listed("web-1", "deploy", "web-1"), listed("db-1", "deploy", "db-1")
	registry := service.daemon.XferRegistry
	forAccount := map[serverlist.XferSlot]serverlist.XferKeys{}
	for _, e := range []ap.ServerEntry{web, db} {
		keys, _ := registry.keys()(e.Fingerprints[0], "")
		forAccount[serverlist.XferSlot{Fingerprint: e.Fingerprints[0], Account: e.Account}] = keys
	}
	if err := saveKeys(registry, forAccount); err != nil {
		t.Fatal(err)
	}
	plan, err := freeze(transfer, viewOf(true, web, db))
	if err != nil || plan.ServerCheck == nil || len(plan.ServerCheck.Targets) != 2 {
		t.Fatalf("plan check %+v, %v", plan.ServerCheck, err)
	}
	if plan, err = freeze(transfer, lc.ServerView{}); err != nil || plan.ServerCheck != nil {
		t.Fatalf("rule off: check %+v, %v", plan.ServerCheck, err)
	}
	unregistered := transfer
	endpoints := *transfer.Transfer
	endpoints.Destination.Target = st.Route("new-1")
	endpoints.Destination.RegistryEntryDigest = endpoints.Destination.Target.Digest()
	unregistered.Transfer = &endpoints
	_, err = freeze(unregistered, viewOf(true, web, db))
	requireRefusal(t, err, ap.RefusalNotEnrolled, "new-1")

	// The registry says which transfer keys the enrolled host has.
	enroll := st.EnrollDraft(st.ID(1), st.T0, false, "web-1")
	line := enroll.EnrollServers.Servers[0]
	keys, _ := registry.keys()(st.Fingerprint("web-1"), "")
	if err := saveKeys(registry, map[serverlist.XferSlot]serverlist.XferKeys{{Fingerprint: line.Fingerprints[0], Account: line.Account}: keys}); err != nil {
		t.Fatal(err)
	}
	if plan, err = freeze(enroll, lc.ServerView{}); err != nil {
		t.Fatal(err)
	}
	if effect := plan.EnrollServers.Servers[0].Effect; effect.XferKeys != ap.XferUses || effect.UsesBoxPub != keys.BoxPub || effect.UsesIDPub != keys.IDPub {
		t.Fatalf("effect %+v", effect)
	}
	if (*XferRegistry)(nil).keys() != nil {
		t.Fatal("a signer without a registry says that it keeps transfer keys")
	}
}

func TestAnswerServerLookup(t *testing.T) {
	t.Parallel()
	web := st.EnrollDraft(st.ID(1), st.T0, false, "web-1", "db-1").EnrollServers.Servers
	renamed := web[0].ServerEntry
	renamed.Name = "production"
	list := serverlist.List{On: true, Entries: []ap.ServerEntry{renamed}}
	none := func(string, string) (serverlist.XferKeys, bool) { return serverlist.XferKeys{}, false }
	asked := []aw.ServerQuery{aw.ServerQuery(web[0].ServerEntry), aw.ServerQuery(web[1].ServerEntry)}

	got := AnswerServerLookup(list, none, asked)
	want := aw.ServerLookup{Checks: true, TransferKeys: true, Servers: []aw.ServerState{{Listed: true, ListedAs: "production"}, {}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	list.On = false
	if got = AnswerServerLookup(list, nil, asked); got.Checks || got.TransferKeys || !got.Servers[0].Listed {
		t.Fatalf("rule off, no transfer keys: %+v", got)
	}
	if _, err := aw.MarshalLocalResponse(aw.KindServerLookup, aw.Response{ApprovalProto: aw.Proto, OK: true, ServerLookup: &got}); err != nil {
		t.Fatal(err)
	}
}

type freezeFunc func() error

func (f freezeFunc) Freeze(context.Context, ap.ApprovalDraft, string, string, time.Time, lc.ServerView) (ap.ApprovalPlanV1, error) {
	return ap.ApprovalPlanV1{}, f()
}

func TestOnlyRefusalTextLeavesTheSigner(t *testing.T) {
	t.Parallel()
	refusal := &ap.Refusal{Name: ap.RefusalNotEnrolled, Text: "web-9 is not on the signer's list."}
	for name, c := range map[string]struct {
		err     error
		code    ap.Code
		message string
		audit   string
	}{
		"refusal": {fmt.Errorf("private path: %w", refusal), ap.CodeInvalidRequest, refusal.Error(), "refused{server_not_enrolled}"},
		"coded":   {&ap.CodeError{Code: ap.CodeInvalidRequest, Field: "f", Msg: "private detail"}, ap.CodeInvalidRequest, "invalid_request", "refused{invalid_request}"},
		"plain":   {errors.New("server_not_enrolled: private detail"), ap.CodeLifecycleUnavailable, "lifecycle_unavailable", "refused{lifecycle_unavailable}"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApprovalDispatchHarness(t, true, func(c2 *lc.Config) { c2.Freezer = freezeFunc(func() error { return c.err }) })
			request := h.requests()[0]
			got := approvalResponse(t, aw.KindSubmit, h.socket(t, approvalRequestFrame(t, request), nil), c.code)
			if got.Error.Message != c.message {
				t.Fatalf("MUTATION-EFFECT signer-text-leaked\nmessage %q, want %q", got.Error.Message, c.message)
			}
			rows := h.refusals(t)
			if len(rows) != 1 || rows[0].Approval == nil || rows[0].Approval.Transition != c.audit {
				t.Fatalf("audit %+v, want %s", rows, c.audit)
			}
		})
	}
}

// Nobody may be asked to approve an enrollment that no list would hold.
func TestEnrollmentNeedsAServerList(t *testing.T) {
	t.Parallel()
	h := newApprovalDispatchHarness(t, true)
	request := aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: st.EnrollDraft(st.ID(2), st.T0, true, "web-1")}
	got := approvalResponse(t, aw.KindSubmit, h.socket(t, approvalRequestFrame(t, request), nil), ap.CodeInvalidRequest)
	if got.Error.Message != "invalid_request" {
		t.Fatal(got.Error.Message)
	}
	if _, err := h.store.Load(ap.RecordKey(h.principal, st.ID(2))); err == nil {
		t.Fatal("the enrollment was stored")
	}
}

// enrollments stores enrollments before the engine reads the store.
func enrollments(t *testing.T, ids ...int) func(*lc.Config) {
	return func(c *lc.Config) {
		principal := fmt.Sprintf("local-uid:%d", os.Getuid())
		for _, id := range ids {
			draft := st.EnrollDraft(st.ID(id), st.T0, true, "web-1")
			rec, answer := ap.Apply(nil, st.SubmitOf(draft, principal, st.T0, time.Hour), ap.Now{Wall: st.T0}, ap.Inputs{Epoch: st.Epoch(1), Settings: ap.LocalSettings})
			if answer.Code != "" || !answer.Changed {
				t.Fatalf("enrollment: %+v", answer)
			}
			if err := c.Store.Commit(ap.RecordKey(principal, draft.RequestID), rec); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// An older client refuses a whole page that holds a kind it doesn't know. A
// page is still full, and its cursor skips nothing.
func TestListOmitsEnrollments(t *testing.T) {
	t.Parallel()
	h := newApprovalDispatchHarness(t, true, enrollments(t, 2, 3, 5)) // holds job 1
	job := aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: approvalDispatchDraft(st.ID(4), ap.CoordinatorExecutor, st.T0, st.Write("touch /tmp/b", 60))}
	approvalResponse(t, aw.KindSubmit, h.socket(t, approvalRequestFrame(t, job), nil), "")
	list := func(cursor string, limit int) aw.Response {
		return approvalResponse(t, aw.KindList, h.socket(t, approvalRequestFrame(t, aw.ListRequest{ApprovalProto: 1, Kind: aw.KindList, Limit: limit, Cursor: cursor}), nil), "")
	}
	first := list("", 1)
	if len(first.Summaries) != 1 || first.Summaries[0].RequestID != st.ID(1) || first.NextCursor == "" {
		t.Fatalf("first page %+v", first)
	}
	second := list(first.NextCursor, 1)
	if len(second.Summaries) != 1 || second.Summaries[0].RequestID != st.ID(4) || second.NextCursor != "" {
		t.Fatalf("second page %+v", second)
	}
	if all := list("", 100); len(all.Summaries) != 2 || all.NextCursor != "" {
		t.Fatalf("one page %+v", all)
	}
	// Its own client still asks for it by its id.
	get := approvalResponse(t, aw.KindGet, h.socket(t, approvalRequestFrame(t, aw.GetRequest{ApprovalProto: 1, Kind: aw.KindGet, RequestID: st.ID(2)}), nil), "")
	if get.Summary.Kind != ap.KindEnrollServers {
		t.Fatalf("get %+v", get.Summary)
	}
}

func TestHostedDraftKinds(t *testing.T) {
	t.Parallel()
	_, transfer := adapterTransfer(t, st.T0)
	for name, c := range map[string]struct {
		draft ap.ApprovalDraft
		ok    bool
	}{
		"job":        {approvalDispatchDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Write("true", 60)), true},
		"enrollment": {st.EnrollDraft(st.ID(1), st.T0, false, "web-1"), true},
		"reveal":     {approvalDispatchDraft(st.ID(1), ap.CoordinatorExecutor, st.T0, st.Reveal("cat /etc/hosts")), false},
		"grant":      {st.GrantDraft(st.ID(1), "web-1", time.Hour, st.T0), false},
		"transfer":   {transfer, false},
	} {
		t.Run(name, func(t *testing.T) {
			var sent []any
			runtime := hostedRuntime(t, forwardFunc(func(_ context.Context, sub string, request any) (HostedApprovalResponse, error) {
				if sub != "local-uid:7" {
					t.Errorf("forwarded for %q", sub)
				}
				sent = append(sent, request)
				return HostedApprovalResponse{}, errors.New("stop here")
			}))
			service, _ := hostedService(t, runtime, NewMockBackend())
			frame := bytes.TrimSpace(approvalRequestFrame(t, aw.SubmitRequest{ApprovalProto: 1, Kind: aw.KindSubmit, Draft: c.draft}))
			code := ap.CodeLifecycleUnavailable // the forwarder's own error
			if !c.ok {
				code = ap.CodeInvalidRequest
			}
			approvalResponse(t, aw.KindSubmit, hostedFrame(t, service, &PeerCredentials{UID: 7}, frame), code)
			if (len(sent) == 1) != c.ok {
				t.Fatalf("forwarded %d requests", len(sent))
			}
		})
	}
}

func TestServerListRequests(t *testing.T) {
	t.Parallel()
	d, _ := newRotation(t)
	for _, c := range []struct{ kind, name string }{{aw.KindServerLookup, "server-lookup"}, {aw.KindServerReport, "server-report"}} {
		t.Run(c.name, func(t *testing.T) {
			frame := bytes.TrimSpace(approvalFixture(t, "local/request-"+c.name+".json"))
			answering := func(status int, body []byte) *Service {
				service, _ := signingKeysService(t, d, forwardTo(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = w.Write(bytes.TrimSpace(body))
				}))
				return service
			}
			want := approvalFixture(t, "local/response-"+c.name+".json")
			if got := hostedFrame(t, answering(http.StatusOK, want), &signingKeysPeer, frame); !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(want)) {
				t.Fatalf("got %s, want %s", got, want)
			}
			older := answering(http.StatusNotFound, approvalFixture(t, "hosted/response-not-found.json"))
			approvalResponse(t, c.kind, hostedFrame(t, older, &signingKeysPeer, frame), ap.CodeSignerIncompatible)

			// A signer that keeps no list answers like one from before the kind.
			local, _ := signingKeysService(t, d, nil)
			if got := hostedFrame(t, local, &signingKeysPeer, frame); !strings.Contains(string(got), "unsupported kind") {
				t.Fatalf("got %s", got)
			}
		})
	}
}

// The card of an older request says what the check says.
func TestLegacyCardShowsTheServerCheck(t *testing.T) {
	h := newLegacyHarness(t)
	caller := approvalCaller{runtime: h.runtime, uid: 7, hasPeer: true, principal: "local-uid:7"}
	check := func(step int) *ap.ServerCheck {
		return &ap.ServerCheck{Digest: strings.Repeat("a", 64), Targets: []ap.CheckedServer{{Step: step, Names: []string{"listed-name"}, CalledAs: "web-1"}}}
	}
	keys, err := h.service.daemon.XferRegistry.Snapshot(st.Fingerprint("web-1"))
	if err != nil {
		t.Fatal(err)
	}
	sign := ApprovalRequest{RequestID: "sign", Submitted: time.Now(), Commands: []CommandReq{{Server: "web-1", Cmd: "cat /etc/hosts", TTLSec: 60, Net: true, Reason: "check"}}}
	register := RegisterApprovalRequest{RequestID: "register", HostFP: legacyFingerprint("web-1"), Label: "web-1", BoxPub: keys.BoxPub, IDPub: keys.IDPub}
	for name, c := range map[string]struct {
		request any
		step    int
	}{"sign": {sign, 1}, "register": {register, 0}} {
		t.Run(name, func(t *testing.T) {
			snapshot := func(servers legacyServers) string {
				prepared, reservation, err := h.service.daemon.prepareLegacy(context.Background(), caller, c.request, nil, servers)
				if err != nil {
					t.Fatal(err)
				}
				h.runtime.Legacy().CancelLegacy(reservation)
				return string(prepared.Data().Snapshot)
			}
			if text := snapshot(legacyServers{}); strings.Contains(text, "listed-name") {
				t.Fatal(text)
			}
			if text := snapshot(legacyServers{check: check(c.step)}); !strings.Contains(text, "listed-name") {
				t.Fatalf("the card doesn't name the server as the list does: %s", text)
			}
			if name == "register" {
				again := register
				again.Effect.Replaces = "other-name"
				c.request = again
				if text := snapshot(legacyServers{check: check(0)}); !strings.Contains(text, "other-name") {
					t.Fatalf("the card doesn't say whose keys it replaces: %s", text)
				}
			}
		})
	}
}
