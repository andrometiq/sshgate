package tools

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cryptossh "golang.org/x/crypto/ssh"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/internal/lineframe"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/hostkey"
	"github.com/karthikeyan5/sshgate/src/keyset"
	"github.com/karthikeyan5/sshgate/src/mcp/registry"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	"github.com/karthikeyan5/sshgate/src/redact/rules"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// listSigner is a signer with a server list behind a real socket: the wire, the
// rules of the list and the record of each request are the ones that a signer
// uses. Only the person at the card is made up.
type listSigner struct {
	t      *testing.T
	clock  *elapsedtest.Fake
	socket string

	mu   sync.Mutex
	list serverlist.List
	xfer map[serverlist.XferSlot]serverlist.XferKeys // nil: it keeps none

	// person decides on the n-th card, from 1. Nil approves every card.
	person func(n int, card ap.EnrollServers) cardVerdict
	// answer refuses the n-th request of a kind ("ServerLookup", "Submit", "Wait",
	// "Get"), or loses its answer with errDrop.
	answer func(kind string, n int) error

	records  map[string]*enrollRecord
	cards    []ap.EnrollServers // as the person sees them
	warnings [][]string         // of each card
	drafts   []ap.ApprovalDraft
	asked    [][]aw.ServerQuery
	reports  []aw.ServerReport // the stored ones
	calls    []string
	next     ap.ApprovalDraft // the draft of the submit that is being answered
}

type cardVerdict int

const (
	approveCard cardVerdict = iota
	declineCard
	ignoreCard      // it expires
	approveUnsaved  // the signer can't write the list
	approveRestart  // it restarts before it saves
	approveNoResult // it never says what became of the list
	approveSlowly   // the outcome comes some seconds after the decision
	approveStale    // the list changes while the card is open
)

type enrollRecord struct {
	r1      ap.R1
	n       int
	outcome *ap.EnrollDone // still to come
	gets    int
}

// errDrop ends a call without an answer, after the signer has acted on it.
var errDrop = errors.New("no answer")

const enrollPrincipal = "uid:1000"

func newListSigner(t *testing.T, clock *elapsedtest.Fake) *listSigner {
	t.Helper()
	dir, err := os.MkdirTemp("", "ls")
	if err != nil {
		t.Fatal(err)
	}
	s := &listSigner{t: t, clock: clock, socket: filepath.Join(dir, "s"), xfer: map[serverlist.XferSlot]serverlist.XferKeys{}, records: map[string]*enrollRecord{}}
	listener, err := net.Listen("unix", s.socket)
	if err != nil {
		t.Fatal(err)
	}
	var serving sync.WaitGroup
	serving.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			serving.Go(func() { s.serve(conn) })
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		serving.Wait()
		_ = os.RemoveAll(dir)
	})
	return s
}

func (s *listSigner) client() *signpkg.ApprovalClient {
	return &signpkg.ApprovalClient{SocketPath: s.socket}
}

func (s *listSigner) keys() serverlist.Keys {
	if s.xfer == nil {
		return nil
	}
	return func(fingerprint, account string) (serverlist.XferKeys, bool) {
		k, ok := s.xfer[serverlist.XferSlot{Fingerprint: fingerprint, Account: account}]
		return k, ok
	}
}

func (s *listSigner) serve(conn net.Conn) {
	defer conn.Close()
	line, err := lineframe.Read(conn, aw.MaxFrameBytes)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	request, err := aw.DecodeLocalRequest(line)
	if err != nil {
		s.t.Errorf("the client sent a request that no signer takes: %v\n%s", err, line)
		return
	}
	kind := strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%T", request), "approvalwire."), "Request")
	s.calls = append(s.calls, kind)
	if submit, ok := request.(aw.SubmitRequest); ok {
		s.next = submit.Draft
	}
	var instead error
	if s.answer != nil {
		instead = s.answer(kind, len(slices.DeleteFunc(slices.Clone(s.calls), func(k string) bool { return k != kind })))
	}
	var resp aw.Response
	if err = instead; err == nil || errors.Is(err, errDrop) {
		resp, err = s.handle(request)
	}
	if errors.Is(instead, errDrop) {
		return
	}
	if err != nil {
		code := ap.CodeInvalidRequest
		if ce := (*ap.CodeError)(nil); errors.As(err, &ce) {
			code = ce.Code
		}
		message := err.Error()
		if refusal := (*ap.Refusal)(nil); errors.As(err, &refusal) {
			message = refusal.Error()
		}
		resp = aw.ErrorResponse(code, message)
	} else {
		resp.ApprovalProto, resp.OK = aw.Proto, true
	}
	frame, err := aw.MarshalLocalResponse(wireKinds[kind], resp)
	if err != nil {
		s.t.Errorf("no signer answers %s like this: %v", kind, err)
		return
	}
	_, _ = conn.Write(frame)
}

var wireKinds = map[string]string{"ServerLookup": aw.KindServerLookup, "Submit": aw.KindSubmit, "Get": aw.KindGet, "Wait": aw.KindWait, "ServerReport": aw.KindServerReport}

func (s *listSigner) handle(request any) (aw.Response, error) {
	one := func(id string) ([]ap.Summary, error) {
		r := s.records[id]
		if r == nil {
			return nil, &ap.CodeError{Code: ap.CodeNotFound}
		}
		return []ap.Summary{ap.View(r.r1, s.now(), statetest.Epoch(1), ap.LocalSettings, false)}, nil
	}
	switch request := request.(type) {
	case aw.ServerLookupRequest:
		s.asked = append(s.asked, request.Servers)
		answer := &aw.ServerLookup{Checks: s.list.On, TransferKeys: s.xfer != nil}
		for _, q := range request.Servers {
			var state aw.ServerState
			state.Listed, state.ListedAs, state.NameTaken, state.Differs, state.Details = serverlist.Answer(s.list, s.keys(), ap.ServerEntry(q))
			answer.Servers = append(answer.Servers, state)
		}
		return aw.Response{ServerLookup: answer}, nil
	case aw.ServerReportRequest:
		answer := &aw.ServerReportAnswer{}
		for _, r := range request.Reports {
			stored := slices.ContainsFunc(s.list.Entries, func(e ap.ServerEntry) bool {
				return e.Account == r.Account && slices.Contains(e.Fingerprints, r.Fingerprint)
			})
			if stored {
				s.reports = append(s.reports, r)
			}
			answer.Stored = append(answer.Stored, stored)
		}
		return aw.Response{ServerReport: answer}, nil
	case aw.SubmitRequest:
		if err := s.submit(request.Draft); err != nil {
			return aw.Response{}, err
		}
		sums, err := one(request.Draft.RequestID)
		if err != nil {
			return aw.Response{}, err
		}
		return aw.Response{Summary: &sums[0]}, nil
	case aw.GetRequest:
		if r := s.records[request.RequestID]; r != nil && r.outcome != nil {
			if r.gets++; r.gets > 3 {
				s.apply(r, *r.outcome)
				r.outcome = nil
			}
		}
		sums, err := one(request.RequestID)
		if err != nil {
			return aw.Response{}, err
		}
		return aw.Response{Summary: &sums[0]}, nil
	case aw.WaitRequest:
		id := request.RequestIDs[0]
		if r := s.records[id]; r != nil && r.r1.Header.Decision == nil {
			s.decide(r, time.Duration(request.WaitSeconds)*time.Second)
		}
		sums, err := one(id)
		return aw.Response{Summaries: sums}, err
	}
	s.t.Errorf("the client asked %T", request)
	return aw.Response{}, &ap.CodeError{Code: ap.CodeInvalidRequest}
}

func (s *listSigner) now() ap.Now {
	return ap.Now{Wall: s.clock.Wall(), Elapsed: s.clock.Elapsed()}
}

func (s *listSigner) apply(r *enrollRecord, cmd ap.Command) {
	after, ans := ap.Apply(&r.r1, cmd, s.now(), ap.Inputs{Epoch: statetest.Epoch(1), Settings: ap.LocalSettings})
	if ans.Code != "" {
		s.t.Errorf("%T: %+v", cmd, ans)
	}
	r.r1 = after
}

func (s *listSigner) submit(d ap.ApprovalDraft) error {
	if d.EnrollServers == nil {
		return errors.New("this signer only enrolls")
	}
	if s.records[d.RequestID] != nil {
		return nil
	}
	s.drafts = append(s.drafts, d)
	card, _, err := serverlist.Enroll(s.list, *d.EnrollServers, s.keys(), nil, nil)
	if err != nil {
		return err
	}
	now := s.clock.Wall()
	plan, err := ap.FreezeDraft(d, ap.FreezeInputs{RequesterPrincipal: enrollPrincipal, Now: now,
		Validity: time.Duration(*d.RequestedValiditySeconds) * time.Second, EnrollServers: &card})
	if err != nil {
		return err
	}
	// The card is the real one: a signer refuses what it can't show on one.
	snapshot, err := approvalreview.BuildSnapshot(plan, &[32]byte{1}, rules.Combined())
	if err != nil {
		return err
	}
	review, err := snapshot.Encode()
	if err != nil {
		return err
	}
	view, err := approvalreview.BuildView(snapshot, approvalreview.Assist{State: ap.AssistPreparing})
	if err != nil {
		return err
	}
	r1, ans := ap.Apply(nil, ap.Submit{Draft: d, Plan: plan, ReviewSnapshot: review, RationaleRedacted: d.Rationale,
		RequiredApprovals: 1, AssistDeadline: now.Add(time.Second), Allowance: ap.LocalSkew}, s.now(), ap.Inputs{Epoch: statetest.Epoch(1), Settings: ap.LocalSettings})
	if ans.Code != "" {
		return &ap.CodeError{Code: ans.Code, Msg: ans.Reason}
	}
	s.cards = append(s.cards, card)
	s.warnings = append(s.warnings, slices.DeleteFunc(view.Headlines, func(line string) bool { return !strings.HasPrefix(line, "⚠️") }))
	s.records[d.RequestID] = &enrollRecord{r1: r1, n: len(s.cards)}
	return nil
}

func (s *listSigner) decide(r *enrollRecord, wait time.Duration) {
	verdict, card := approveCard, s.cards[r.n-1]
	if s.person != nil {
		verdict = s.person(r.n, card)
	}
	if verdict == ignoreCard {
		s.clock.Advance(wait)
		s.apply(r, ap.Tick{})
		return
	}
	s.clock.Advance(min(wait, 5*time.Second))
	decision := ap.Decision{Status: ap.ApprovalApproved, DecidedAt: s.clock.Wall(), DecidedBy: "telegram:1", Epoch: statetest.Epoch(1),
		AssistBound: ap.AssistBound{State: ap.AssistUnavailable}}
	if verdict == declineCard {
		decision.Status = ap.ApprovalDenied
	}
	r.r1.Header.Decision = &decision
	if verdict == declineCard || verdict == approveNoResult {
		return
	}
	done := ap.EnrollDone{Applied: true}
	if verdict == approveStale {
		s.list.Entries = append(slices.Clone(s.list.Entries), listedAs(card.Servers[0].Name, "root", "stale"))
		slices.SortFunc(s.list.Entries, func(a, b ap.ServerEntry) int { return strings.Compare(a.Name, b.Name) })
	}
	now, after, err := serverlist.Enroll(s.list, card, s.keys(), nil, nil)
	switch {
	case verdict == approveUnsaved:
		done = ap.EnrollDone{Reason: ap.EnrollWriteFailed}
	case verdict == approveRestart:
		done = ap.EnrollDone{Reason: ap.EnrollRestart}
	case err != nil || !serverlist.SameEffect(card, now):
		done = ap.EnrollDone{Reason: ap.EnrollListChanged}
	default:
		s.save(card, after)
	}
	if verdict == approveSlowly {
		r.outcome = &done
		return
	}
	s.apply(r, done)
}

func (s *listSigner) save(card ap.EnrollServers, after serverlist.List) {
	s.list = after
	s.saveKeys(serverlist.SavedKeys(card))
}

func (s *listSigner) saveKeys(saves map[serverlist.XferSlot]serverlist.XferKeys) {
	for slot, keys := range saves {
		if keys == (serverlist.XferKeys{}) {
			delete(s.xfer, slot)
		} else {
			s.xfer[slot] = keys
		}
	}
}

// keep saves keys for one host key and account, as an earlier approval did.
func (s *listSigner) keep(key, account, label string, keys AddedServer) {
	s.saveKeys(map[serverlist.XferSlot]serverlist.XferKeys{{Fingerprint: madeFingerprint(key), Account: account}: {Label: label, BoxPub: keys.BoxPub, IDPub: keys.IDPub}})
}

// has puts entries on the list, as an earlier card did.
func (s *listSigner) has(on bool, entries ...ap.ServerEntry) {
	s.t.Helper()
	s.list = serverlist.List{On: on, Entries: entries}
	slices.SortFunc(s.list.Entries, func(a, b ap.ServerEntry) int { return strings.Compare(a.Name, b.Name) })
	if err := s.list.Validate(); err != nil {
		s.t.Fatal(err)
	}
}

// add puts a server on the list, as another login can at any time.
func (s *listSigner) add(e ap.ServerEntry) {
	s.has(s.list.On, append(slices.Clone(s.list.Entries), e)...)
}

// drop takes a server off the list, as another person can at any time.
func (s *listSigner) drop(name string) { s.list, _ = serverlist.Remove(s.list, name) }

func (s *listSigner) names() string {
	var names []string
	for _, e := range s.list.Entries {
		names = append(names, e.Name)
	}
	return strings.Join(names, " ")
}

// cardNames are the names on each card, and "+on" on the one that turns checks on.
func (s *listSigner) cardNames() (cards []string) {
	for _, d := range s.drafts {
		var names []string
		for _, line := range d.EnrollServers.Servers {
			names = append(names, line.Name)
		}
		if d.EnrollServers.TurnOn {
			names = append(names, "+on")
		}
		cards = append(cards, strings.Join(names, " "))
	}
	return cards
}

func madeHostKey(name string) cryptossh.PublicKey {
	seed := sha256.Sum256([]byte("host key " + name))
	key, err := cryptossh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		panic(err)
	}
	return key
}

func madeFingerprint(name string) string { return hostkey.Fingerprint(madeHostKey(name)) }

func madeKeyLines(names ...string) string {
	var out strings.Builder
	for _, name := range names {
		out.Write(cryptossh.MarshalAuthorizedKey(madeHostKey(name)))
	}
	return out.String()
}

// listedAs is a list entry at the address that fleetHost gives the name.
func listedAs(name, account string, keys ...string) ap.ServerEntry {
	e := ap.ServerEntry{Name: name, Account: account, Host: name + ".example.net", Port: 22}
	for _, k := range keys {
		e.Fingerprints = append(e.Fingerprints, madeFingerprint(k))
	}
	slices.Sort(e.Fingerprints)
	return e
}

func at(e ap.ServerEntry, host string) ap.ServerEntry { e.Host = host; return e }

// fleetHost is a server of one login: its account is deploy, its keys are named
// after it, and the first is the stored one.
type fleetHost struct {
	alias    string
	account  string
	host     string
	keys     []string
	stored   string // instead of the first key's fingerprint; "none" for none
	readOnly bool
	down     bool
	shows    func() (string, int, error)
}

func fleetHosts(aliases ...string) (hosts []fleetHost) {
	for _, a := range aliases {
		hosts = append(hosts, fleetHost{alias: a})
	}
	return hosts
}

// enrollFleet is one login with its servers.json, on a signer that others may share.
type enrollFleet struct {
	t        *testing.T
	signer   *listSigner
	clock    *elapsedtest.Fake
	out      bytes.Buffer
	ceremony ServersCeremony

	mu    sync.Mutex
	shows map[string]func() (string, int, error) // by address
	reads int
	// gates answer everything but the question for the host keys, by address. A
	// server without one has the lease off, or is down.
	gates map[string]gateFunc
}

type gateFunc func(wire string, stderr io.Writer) (stdout string, exit int, err error)

func newEnrollFleet(t *testing.T, hosts ...fleetHost) *enrollFleet {
	t.Helper()
	clock := elapsedtest.NewFake(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	return newLogin(t, newListSigner(t, clock), hosts...)
}

func newLogin(t *testing.T, signer *listSigner, hosts ...fleetHost) *enrollFleet {
	t.Helper()
	servers, err := registry.New(filepath.Join(t.TempDir(), "servers.json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &enrollFleet{t: t, signer: signer, clock: signer.clock, shows: map[string]func() (string, int, error){}, gates: map[string]gateFunc{}}
	f.ceremony = ServersCeremony{
		Runner: &Runner{Servers: servers, Phased: f, Approvals: signer.client(), Clock: signer.clock,
			SyncSleep: func(ctx context.Context, d time.Duration) error { signer.clock.Advance(d); return ctx.Err() }},
		Out:    &f.out,
		Lookup: signer.client().ServerLookup,
	}
	for _, h := range hosts {
		f.register(h)
	}
	return f
}

func (f *enrollFleet) register(h fleetHost) {
	f.t.Helper()
	if h.account == "" {
		h.account = "deploy"
	}
	if h.host == "" {
		h.host = h.alias + ".example.net"
	}
	if h.keys == nil {
		h.keys = []string{h.alias}
	}
	switch h.stored {
	case "":
		h.stored = madeFingerprint(h.keys[0])
	case "none":
		h.stored = ""
	}
	if h.shows == nil {
		h.shows = func() (string, int, error) { return madeKeyLines(h.keys...), 0, nil }
	}
	if h.down {
		h.shows = func() (string, int, error) { return "", -1, errors.New("dial tcp: i/o timeout") }
	}
	entry := registry.Entry{Host: h.host, Port: 22, User: h.account, ReadOnly: h.readOnly, Fingerprint: h.stored, AddedAt: f.clock.Wall()}
	if err := f.ceremony.Runner.Servers.Add(h.alias, entry); err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.shows[h.host] = h.shows
}

func (f *enrollFleet) RunPhasedTo(_ context.Context, host, _ string, _ int, wire string, stdin io.Reader, guard func() error, out, errOut io.Writer) (int, error) {
	f.mu.Lock()
	show, gate := f.shows[host], f.gates[host]
	f.reads++
	f.mu.Unlock()
	if show != nil && stdin == nil && guard == nil && (gate != nil && wire != sigwire.HostKeysCommand || wire == keyset.StatusVerb) {
		if gate == nil {
			if _, exit, err := show(); err != nil {
				return exit, err
			}
			gate = leaseState("off")
		}
		text, exit, err := gate(wire, errOut)
		_, _ = io.WriteString(out, text)
		return exit, err
	}
	if wire != sigwire.HostKeysCommand || stdin != nil || guard != nil || show == nil {
		f.t.Errorf("sent %q to %s, stdin %v", wire, host, stdin != nil)
		return -1, errors.New("unexpected")
	}
	text, exit, err := show()
	_, _ = io.WriteString(out, text)
	return exit, err
}

// leaseState is a v0.4 gate that has the lease in this state and takes any read.
func leaseState(state string) gateFunc {
	return func(wire string, _ io.Writer) (string, int, error) {
		if wire == keyset.StatusVerb {
			return `{"format":"absent","lease":{"state":"` + state + `","keys":[]}}` + "\n", 0, nil
		}
		return "", 0, nil
	}
}

// run gives the exit code and what was printed since the last run.
func (f *enrollFleet) run(verb string, names ...string) (int, string) {
	f.out.Reset()
	code := ServersCommand(context.Background(), f.ceremony, verb, names)
	return code, f.out.String()
}

func (f *enrollFleet) add(added AddedServer) (AddedEnding, string) {
	f.out.Reset()
	ending := EnrollAddedServer(context.Background(), f.ceremony, added)
	return ending, f.out.String()
}

// wantRun runs a command and checks its exit code, the cards it sent and the
// texts it printed, in this order.
func (f *enrollFleet) wantRun(command string, exit int, cards []string, texts ...string) string {
	f.t.Helper()
	f.signer.drafts = nil
	words := strings.Fields(command)
	got, out := f.run(words[0], words[1:]...)
	if sent := f.signer.cardNames(); got != exit || !slices.Equal(sent, cards) {
		f.t.Errorf("%s: exit %d, cards %q; want %d, %q; printed:\n%s", command, got, sent, exit, cards, out)
	}
	wantTexts(f.t, out, texts)
	return out
}

func manyHosts(n int) []fleetHost {
	hosts := make([]fleetHost, n)
	for i := range hosts {
		hosts[i].alias = fmt.Sprintf("s%02d", i)
	}
	return hosts
}
