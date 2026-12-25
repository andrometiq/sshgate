package signerkit

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/serverlist"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

var (
	webServer = newServer("web-1")
	dbServer  = newServer("db-1")
)

// newServer is a server with a host key of the real form.
func newServer(name string) ap.ServerEntry {
	e := listed(name, "deploy", name)
	e.Fingerprints = []string{legacyFingerprint(name)}
	return e
}

// routeTo is the route of a request to newServer(alias).
func routeTo(alias string) ap.RouteSnapshot {
	r := st.Route(alias)
	r.TrustedHostFingerprint = legacyFingerprint(alias)
	return r
}

// listStore is a store whose next commits a test can make fail.
type listStore struct {
	lc.MemStore
	mu   sync.Mutex
	hook func(key string, rec ap.R1) error
}

func (*listStore) Reopen() error { return nil }
func (*listStore) Close() error  { return nil }

func (s *listStore) Commit(key string, rec ap.R1) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hook != nil {
		if err := s.hook(key, rec); err != nil {
			return err
		}
	}
	return s.MemStore.Commit(key, rec)
}

func (s *listStore) onCommit(hook func(key string, rec ap.R1) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hook = hook
}

// listNotifier delivers every card at once and keeps what a tap needs.
type listNotifier struct {
	mu    sync.Mutex
	sent  int64
	cards map[string]ap.CardTap
	texts map[string]string // the review text behind each card
}

func (n *listNotifier) Burst(_ context.Context, fn func(lc.BurstSession) error) error { return fn(n) }
func (n *listNotifier) SendParts(context.Context, lc.Notification) ([]int64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent++
	return []int64{n.sent}, nil
}
func (n *listNotifier) SendCard(_ context.Context, note lc.Notification) (int64, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent++
	n.cards[note.Handle] = ap.CardTap{Handle: note.Handle, Challenge: note.Challenge, MsgID: n.sent}
	n.texts[note.Handle] = string(note.Snapshot)
	return n.sent, nil
}
func (n *listNotifier) EditCard(_ context.Context, msg int64, note lc.Notification) (lc.EditOutcome, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.cards[note.Handle] = ap.CardTap{Handle: note.Handle, Challenge: note.Challenge, MsgID: msg}
	return lc.EditConfirmed, nil
}
func (*listNotifier) EditStatus(context.Context, int64, lc.StatusDisplay) error { return nil }
func (*listNotifier) MarkIncomplete(context.Context, int64) error               { return nil }

// statusNotifier also keeps the last status of the cards of older requests.
type statusNotifier struct {
	*legacyTestNotifier
	statuses  []string
	onDeliver func()
}

func (n *statusNotifier) Deliver(ctx context.Context, p *lc.PreparedLegacyApproval) (lc.LegacyDelivery, error) {
	if n.onDeliver != nil {
		fn := n.onDeliver
		n.onDeliver = nil
		fn()
	}
	return n.legacyTestNotifier.Deliver(ctx, p)
}

func (n *statusNotifier) EditStatus(_ context.Context, _ *lc.PreparedLegacyApproval, status string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.statuses = append(n.statuses, status)
	return nil
}

// listHarness is a local signer with a server list: the daemon, the runtime and
// the files are real, only Telegram and the record store are not. It runs in a
// synctest bubble.
type listHarness struct {
	t         *testing.T
	service   *Service
	runtime   *ApprovalRuntime
	store     *listStore
	list      *ServerList
	registry  *XferRegistry
	leases    *ReadLeases
	clock     *elapsedtest.Fake
	cards     *listNotifier
	older     *statusNotifier
	signer    *hookedSigner
	minting   func() // runs between a mint and its commit
	auditPath string
}

// hookedSigner counts signatures and can run something right before one.
type hookedSigner struct {
	crypto.Signer
	calls  int
	before func()
}

func (s *hookedSigner) Sign(r io.Reader, b []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls++
	if s.before != nil {
		s.before()
	}
	return s.Signer.Sign(r, b, opts)
}

type hookedMinter struct {
	lc.Minter
	h *listHarness
}

func (m hookedMinter) Mint(ctx context.Context, plan ap.ApprovalPlanV1, spec ap.MintSpec) ([]string, error) {
	out, err := m.Minter.Mint(ctx, plan, spec)
	if m.h.minting != nil {
		m.h.minting()
	}
	return out, err
}

func newListHarness(t *testing.T, on bool, entries ...ap.ServerEntry) *listHarness {
	t.Helper()
	dir := t.TempDir()
	h := &listHarness{t: t, store: &listStore{}, clock: elapsedtest.NewFake(st.T0), auditPath: filepath.Join(dir, "audit.jsonl")}
	h.cards = &listNotifier{cards: map[string]ap.CardTap{}, texts: map[string]string{}}
	h.older = &statusNotifier{legacyTestNotifier: &legacyTestNotifier{artifacts: map[string]*lc.PreparedLegacyApproval{}}}
	audit, err := OpenAuditLog(h.auditPath)
	h.must(err)
	h.registry, err = LoadXferRegistry(filepath.Join(dir, "xfer-registry.json"))
	h.must(err)
	h.list = LoadServerList(filepath.Join(dir, "server-list.json"), h.registry)
	h.save(on, entries...)
	h.leases, err = OpenReadLeases(dir)
	h.must(err)
	key, _ := goldenSignerKey()
	h.signer = &hookedSigner{Signer: key}
	h.service, err = New(Config{Signer: h.signer, Backend: &StubBackend{}, Audit: audit, XferRegistry: h.registry, ServerList: h.list, ReadLeases: h.leases, NowFunc: h.clock.Wall})
	h.must(err)
	legacy, err := lc.NewLegacyService(lc.LegacyConfig{Clock: h.clock, LegacyNotifier: h.older, Assessor: &legacyTestAssessor{}, AuditWriter: h.service.ApprovalAuditWriter()})
	h.must(err)
	h.runtime, err = NewApprovalRuntime(ApprovalRuntimeConfig{
		Store: h.store, Legacy: legacy, PrepareLegacy: h.older.prepare,
		NewEngine: func(store lc.Store) (*lc.Engine, error) {
			return lc.New(lc.Config{
				Store: store, Clock: h.clock, Freezer: h.service.ApprovalFreezer(time.Hour), SnapshotBuilder: h.service.ApprovalSnapshotBuilder(),
				Minter: hookedMinter{h.service.ApprovalMinter(), h}, XferDigests: h.service.ApprovalXferDigests(), AuditWriter: h.service.ApprovalAuditWriter(),
				Notifier: h.cards, LegacyService: legacy, Servers: h.service.ApprovalServers(),
			})
		},
	})
	h.must(err)
	h.must(h.service.AttachApprovals(h.runtime))
	done := make(chan error, 1)
	go func() { done <- h.runtime.Run(context.Background()) }()
	t.Cleanup(func() {
		h.service.Close()
		h.runtime.Close()
		<-done
		audit.Close()
	})
	synctest.Wait()
	return h
}

func (h *listHarness) must(err error) {
	h.t.Helper()
	if err != nil {
		h.t.Fatal(err)
	}
}

// save puts a list in force as an earlier change left it.
func (h *listHarness) save(on bool, entries ...ap.ServerEntry) {
	h.t.Helper()
	listed := make([]listedServer, len(entries))
	for i, e := range entries {
		listed[i] = listedServer{ServerEntry: e, EnrolledBy: "telegram:9", EnrolledAt: st.T0.Add(-time.Hour)}
	}
	slices.SortFunc(listed, func(a, b listedServer) int { return strings.Compare(a.Name, b.Name) })
	h.list.mu.Lock()
	defer h.list.mu.Unlock()
	h.must(h.list.saveLocked(on, listChange{By: "telegram:9", At: st.T0.Add(-time.Hour)}, listed))
}

func (h *listHarness) engine() *lc.Engine {
	h.t.Helper()
	e, err := h.runtime.Current()
	h.must(err)
	return e
}

// recover waits until a stopped engine has its successor.
func (h *listHarness) recover() *lc.Engine {
	h.t.Helper()
	time.Sleep(5 * time.Second)
	synctest.Wait()
	return h.engine()
}

// restart is a clean stop of the engine and its successor.
func (h *listHarness) restart() *lc.Engine {
	h.t.Helper()
	h.must(h.engine().Close())
	return h.recover()
}

func (h *listHarness) submit(drafts ...ap.ApprovalDraft) {
	h.t.Helper()
	for _, d := range drafts {
		_, err := h.engine().Submit(context.Background(), st.PrincipalA, d)
		h.must(err)
	}
	h.settle()
}

// settle lets every assist run out, so that each card gets its Approve button.
func (h *listHarness) settle() {
	h.clock.Advance(5 * time.Second)
	time.Sleep(2 * time.Second)
	synctest.Wait()
}

func (h *listHarness) record(n int) ap.R1 {
	h.t.Helper()
	rec, err := h.store.Load(ap.RecordKey(st.PrincipalA, st.ID(n)))
	h.must(err)
	return rec
}

func (h *listHarness) tap(n int, decision string) ap.CastVote {
	h.t.Helper()
	entries := h.record(n).Payload.CardEntries
	h.cards.mu.Lock()
	defer h.cards.mu.Unlock()
	card, ok := h.cards.cards[entries[len(entries)-1].Handle]
	if !ok {
		h.t.Fatalf("request %d has no card", n)
	}
	return ap.CastVote{Operator: st.Operator, Decision: decision, Authn: "telegram", Card: &card}
}

func (h *listHarness) vote(n int, decision string) (ap.Answer, error) {
	h.t.Helper()
	return h.engine().Vote(h.tap(n, decision))
}

func (h *listHarness) approve(ids ...int) {
	h.t.Helper()
	for _, n := range ids {
		answer, err := h.vote(n, ap.VoteApprove)
		h.must(err)
		if answer.Noise || answer.Reason != "" {
			h.t.Fatalf("approve %d: %+v", n, answer)
		}
	}
	synctest.Wait()
}

func (h *listHarness) claim(n int) (ap.Answer, error) {
	h.t.Helper()
	return h.claimFrom(h.engine(), n)
}

func (h *listHarness) claimFrom(e *lc.Engine, n int) (ap.Answer, error) {
	h.t.Helper()
	return e.Claim(context.Background(), st.PrincipalA, st.ID(n), ap.Claim{Token: st.Token(st.ID(n)), PlanHash: h.record(n).Header.PlanHash})
}

func (h *listHarness) wantClaim(n int, status ap.ClaimStatus, reason string) {
	h.t.Helper()
	got, err := h.claim(n)
	h.must(err)
	if got.Claim != status || got.Reason != reason || (status != ap.ClaimSignatures) != (len(got.Signatures) == 0) {
		h.t.Fatalf("claim %d: %s %q with %d signatures, want %s %q", n, got.Claim, got.Reason, len(got.Signatures), status, reason)
	}
}

func (h *listHarness) wantOutcome(n int, state, reason string) {
	h.t.Helper()
	got := h.record(n).Header.Enrollment
	switch {
	case state == "" && got == nil:
	case got == nil || got.State != state || got.Reason != reason:
		h.t.Fatalf("outcome of %d: %+v, want %q %q", n, got, state, reason)
	}
}

func (h *listHarness) wantListed(names ...string) {
	h.t.Helper()
	list, err := h.list.List()
	h.must(err)
	var got []string
	for _, e := range list.Entries {
		got = append(got, e.Name)
	}
	if strings.Join(got, " ") != strings.Join(names, " ") {
		h.t.Fatalf("listed %v, want %v", got, names)
	}
}

// failWrites makes the next writes of the list fail. landed says whether the new
// file is in place, uncertain what the signer is told.
func (h *listHarness) failWrites(landed, uncertain bool) {
	h.list.mu.Lock()
	defer h.list.mu.Unlock()
	h.list.write = func(path string, data []byte, mode os.FileMode) error {
		h.list.write = atomicWrite // l.mu is held
		if landed {
			if err := atomicWrite(path, data, mode); err != nil {
				return err
			}
		}
		if uncertain {
			return &uncertainWriteError{errors.New("injected")}
		}
		return errors.New("injected")
	}
}

func (h *listHarness) auditRows() []AuditEvent {
	h.t.Helper()
	data, err := os.ReadFile(h.auditPath)
	h.must(err)
	var out []AuditEvent
	for line := range strings.Lines(string(data)) {
		var e AuditEvent
		h.must(json.Unmarshal([]byte(line), &e))
		out = append(out, e)
	}
	return out
}

func (h *listHarness) audits(want string) []AuditEvent {
	h.t.Helper()
	return slices.DeleteFunc(h.auditRows(), func(e AuditEvent) bool {
		return e.Approval == nil || !strings.HasPrefix(e.Approval.Transition, want)
	})
}

// frame sends one request on the socket path and returns where its answer
// goes.
func (h *listHarness) frame(request any) (*bytes.Buffer, <-chan error) {
	h.t.Helper()
	raw, err := json.Marshal(request)
	h.must(err)
	conn := &dispatchConn{Reader: bytes.NewReader(append(raw, '\n'))}
	done := make(chan error, 1)
	go func() {
		done <- h.service.HandleSignRequestWithPeer(context.Background(), conn, &PeerCredentials{UID: 1000})
	}()
	synctest.Wait()
	return &conn.Buffer, done
}

// answered is the answer to a request that must not wait for a person.
func (h *listHarness) answered(request any) string {
	h.t.Helper()
	got, done := h.frame(request)
	select {
	case err := <-done:
		h.must(err)
	default:
		h.t.Fatalf("the request waits for a person")
	}
	return got.String()
}

// tapOlder is a tap on the last card of an older request.
func (h *listHarness) tapOlder(decision string) lc.LegacyTapResult {
	h.t.Helper()
	return h.tapOlderCard(len(h.older.delivered)-1, decision)
}

func (h *listHarness) tapOlderCard(card int, decision string) lc.LegacyTapResult {
	h.t.Helper()
	h.older.mu.Lock()
	data := h.older.delivered[card].Data()
	h.older.mu.Unlock()
	got, err := h.runtime.Legacy().VoteLegacy(ap.CastVote{Operator: st.Operator, Decision: decision, Card: &ap.CardTap{Handle: data.Context.Handle, Challenge: data.Context.Challenge}}, func(lc.LegacyTapResult) {})
	h.must(err)
	synctest.Wait()
	return got
}

func (h *listHarness) lastOlderCard() string {
	h.t.Helper()
	h.older.mu.Lock()
	defer h.older.mu.Unlock()
	var text strings.Builder
	for _, m := range h.older.delivered[len(h.older.delivered)-1].Data().Payload {
		text.Write(m.Bytes)
		text.WriteByte('\n')
	}
	return text.String()
}

func (h *listHarness) job(n int, alias string) ap.ApprovalDraft {
	return h.jobOn(n, alias)
}

// jobOn is a job with one step on each server.
func (h *listHarness) jobOn(n int, aliases ...string) ap.ApprovalDraft {
	steps := make([]st.StepSpec, len(aliases))
	for i, alias := range aliases {
		steps[i] = st.StepSpec{Route: ap.RouteSignedWrite, Command: "touch /tmp/a", TTL: 60, Alias: alias}
	}
	d := st.AtPickup(st.JobDraft(st.ID(n), ap.CoordinatorExecutor, h.clock.Wall(), steps...))
	for i, alias := range aliases {
		target := routeTo(alias)
		d.CommandJob.Steps[i].Target, d.CommandJob.Steps[i].RegistryEntryDigest = target, target.Digest()
	}
	return d
}

func (h *listHarness) grant(n int, alias string) ap.ApprovalDraft {
	d := st.GrantDraft(st.ID(n), alias, time.Hour, h.clock.Wall())
	d.StandingGrant.TrustedHostFingerprint, d.StandingGrant.RegistryEntryDigest = legacyFingerprint(alias), routeTo(alias).Digest()
	return d
}

func (h *listHarness) transfer(n int) ap.ApprovalDraft {
	d := h.job(n, "web-1")
	d.Kind, d.CommandJob = ap.KindTransfer, nil
	end := func(alias, path string) ap.TransferEndpoint {
		target := routeTo(alias)
		return ap.TransferEndpoint{Target: target, RegistryEntryDigest: target.Digest(), Path: path}
	}
	d.Transfer = &ap.Transfer{Source: end("web-1", "/etc/secret"), Destination: end("db-1", "/srv/secret"), Mode: ap.TransferMode, SignatureTTLSeconds: 60}
	return d
}

func (h *listHarness) enrollment(n int, turnOn bool, entries ...ap.ServerEntry) ap.ApprovalDraft {
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name
	}
	d := st.EnrollDraft(st.ID(n), h.clock.Wall(), turnOn, names...)
	for i, e := range entries {
		d.EnrollServers.Servers[i].ServerEntry = e
	}
	return d
}

// keyPair is a pair of transfer keys, another one for each n.
func keyPair(n byte) (box, id string) {
	var b [32]byte
	b[0] = n
	identity := make(ed25519.PublicKey, 32)
	identity[0] = n
	return xfer.BoxPublicText(&b), xfer.IDPublicText(identity)
}

// hold gives an account transfer keys, or takes them away if n is 0. An empty
// account is a registration that named none.
func (h *listHarness) hold(e ap.ServerEntry, account string, n byte) {
	h.t.Helper()
	keys := serverlist.XferKeys{}
	if n != 0 {
		keys.Label = e.Name
		keys.BoxPub, keys.IDPub = keyPair(n)
	}
	saves := map[serverlist.XferSlot]serverlist.XferKeys{}
	for _, fp := range e.Fingerprints {
		saves[serverlist.XferSlot{Fingerprint: fp, Account: account}] = keys
	}
	h.must(saveKeys(h.registry, saves))
}

func saveKeys(r *XferRegistry, saves map[serverlist.XferSlot]serverlist.XferKeys) error {
	return r.change(func() (map[serverlist.XferSlot]serverlist.XferKeys, error) { return saves, nil })
}

func (h *listHarness) wantKeys(fingerprint, account, label string, n byte) {
	h.t.Helper()
	got, ok := h.registry.keys()(fingerprint, account)
	if n == 0 {
		if ok {
			h.t.Fatalf("%s of %s still has the keys of %q", account, fingerprint, got.Label)
		}
		return
	}
	box, id := keyPair(n)
	if want := (serverlist.XferKeys{Label: label, BoxPub: box, IDPub: id}); got != want {
		h.t.Fatalf("%s has %+v, want %+v", fingerprint, got, want)
	}
	// What is in use is also what a restart finds.
	saved, err := LoadXferRegistry(h.registry.path)
	h.must(err)
	if onDisk, _ := saved.keys()(fingerprint, account); onDisk != got {
		h.t.Fatalf("%s: saved %+v, in use %+v", fingerprint, onDisk, got)
	}
}

// crash makes the first commit that match accepts fail. landed says whether it
// is saved all the same, clean whether the store knows that it is not.
func (h *listHarness) crash(landed, clean bool, match func(ap.R1) bool) {
	done := false
	h.store.onCommit(func(key string, rec ap.R1) error {
		if done || !match(rec) {
			return nil
		}
		done = true
		if landed {
			if err := h.store.MemStore.Commit(key, rec); err != nil {
				return err
			}
		}
		if clean {
			return errors.New("disk full")
		}
		return &ap.CodeError{Code: ap.CodeStorageUncertain}
	})
}

// duringWrite runs fn right before the next write of the list.
func (h *listHarness) duringWrite(fn func()) {
	h.list.mu.Lock()
	defer h.list.mu.Unlock()
	h.list.write = func(path string, data []byte, mode os.FileMode) error {
		h.list.write = atomicWrite // l.mu is held
		fn()
		return atomicWrite(path, data, mode)
	}
}

// breakList damages the file and returns what it was.
func (h *listHarness) breakList() []byte {
	h.t.Helper()
	good, err := os.ReadFile(h.list.path)
	h.must(err)
	h.must(os.WriteFile(h.list.path, good[:len(good)/2], 0o600))
	return good
}

func (h *listHarness) repairList(good []byte) {
	h.t.Helper()
	h.must(os.WriteFile(h.list.path, good, 0o600))
}

// registerBoth gives both listed servers transfer keys, 7 and 8.
func (h *listHarness) registerBoth() { h.t.Helper(); h.registerBothAs("deploy") }

// registerBothAs registers keys for both servers. An empty account is what a
// client from before the accounts did.
func (h *listHarness) registerBothAs(account string) {
	h.t.Helper()
	h.hold(webServer, account, 7)
	h.hold(dbServer, account, 8)
}

// olderRequests is one valid request of each older kind that depends on a
// server.
func (h *listHarness) olderRequests() map[string]any {
	box, id := keyPair(9)
	web, db := legacyFingerprint("web-1"), legacyFingerprint("db-1")
	return map[string]any{
		"sign":     signRequest{Kind: "sign", RequestID: "older", Commands: []signRequestCmd{{Server: "web-1", Host: web, Cmd: "cat /etc/hosts", TTLSec: 60, Net: true, Reason: "check"}}},
		"transfer": transferRequest{Kind: "transfer", RequestID: "older", SrcAlias: "web-1", SrcFP: web, DestAlias: "db-1", DestFP: db, SrcPath: "/etc/secret", DestPath: "/srv/secret", Mode: "0600", TTLSec: 60},
		"register": registerXferKeyRequest{Kind: "register_xfer_key", RequestID: "older", HostFP: web, Account: "deploy", Label: "web-1", BoxPub: box, IDPub: id},
	}
}

// wantRepeatedTap is what another tap on a decided card is told.
func (h *listHarness) wantRepeatedTap(n int, want string) {
	h.t.Helper()
	card := h.tap(n, ap.VoteApprove).Card
	got, err := h.engine().CallbackReadiness(card.Handle, card.Challenge)
	h.must(err)
	if got.Decision != want {
		h.t.Fatalf("a repeated tap on %d says %q, want %q", n, got.Decision, want)
	}
}

// wantListedLocked is wantListed for a caller that holds the list's read lock.
func (h *listHarness) wantListedLocked(names ...string) {
	h.t.Helper()
	var got []string
	for _, e := range h.list.list.Entries {
		got = append(got, e.Name)
	}
	if !slices.Equal(got, names) {
		h.t.Fatalf("listed %v, want %v", got, names)
	}
}
