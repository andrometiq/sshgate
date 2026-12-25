package hosted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/elapsed/elapsedtest"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/policystore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/policywire"
)

const (
	clientKey  = "key-client"
	laptopKey  = "key-laptop"
	clientAuth = `{"error":"unauthorized"}`
)

var listTarget = func() string {
	query, err := (aw.HostedListQuery{Limit: 20}).Encode()
	if err != nil {
		panic(err)
	}
	return aw.HostedRoot + "?" + query
}()

func machineTestCore(t *testing.T) *signerkit.Service {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	return core
}

// machineFixture is a signer on a database file with two machines: "client",
// from the key file and owned by the operator of that name, and "laptop", added
// by command and owned by the operator "other".
type machineFixture struct {
	s     *Server
	e     *ApprovalV2Engine
	db    *sqlitestore.DB
	clock *elapsedtest.Fake
}

func machineConfig(t *testing.T, db *sqlitestore.DB, key string) Config {
	return Config{Core: machineTestCore(t), Store: db, MachineClients: db, APIKey: key, MachineClientID: "client", RequiredApprovals: 1,
		Auth:   AuthConfig{RPID: "localhost", RPOrigins: []string{"https://localhost"}, SessionTTL: 24 * time.Hour},
		Human:  HumanAPIConfig{ApprovalPolicy: ApprovalPolicy{DenyVeto: true}},
		Logger: log.New(io.Discard, "", 0), PollWait: 20 * time.Millisecond}
}

func newMachineFixture(t *testing.T) machineFixture {
	t.Helper()
	e, db, clock := approvalEngineFixture(t, true)
	createCancelAdmin(t, db)
	approvalWorkerSink(e)
	f := machineFixture{e: e, db: db, clock: clock}
	f.serve(t, clientKey)
	f.add(t, "laptop", laptopKey, "other")
	return f
}

// serve starts a server on the fixture's database and engine.
func (f *machineFixture) serve(t *testing.T, key string) {
	t.Helper()
	s, err := New(machineConfig(t, f.db, key))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f.e.config.MachineClients = f.db
	if err := s.AttachApprovals(f.e); err != nil {
		t.Fatal(err)
	}
	s.Human.Auth.now = f.clock.Wall
	e := f.e
	s.Human.ordinaryEngine = func() *ApprovalV2Engine { return e }
	f.s = s
}

func (f machineFixture) add(t *testing.T, id, key, owner string) {
	t.Helper()
	if err := f.db.AddMachineClient(context.Background(), id, tokenSHA256(key), owner, f.clock.Wall()); err != nil {
		t.Fatal(err)
	}
}

func (f machineFixture) rotate(t *testing.T, id, key string) {
	t.Helper()
	if err := f.db.RotateMachineClient(context.Background(), id, tokenSHA256(key), f.clock.Wall()); err != nil {
		t.Error(err)
	}
}

func (f machineFixture) revoke(t *testing.T, id string) {
	t.Helper()
	if err := f.db.RevokeMachineClient(context.Background(), id, "root", f.clock.Wall(), nil); err != nil {
		t.Error(err)
	}
}

func (f machineFixture) exec(t *testing.T, statements ...string) {
	t.Helper()
	execSQL(t, f.db, statements...)
}

func execSQL(t *testing.T, db *sqlitestore.DB, statements ...string) {
	t.Helper()
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, statement := range statements {
		if _, err := tx.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func (f machineFixture) do(key, method, target string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	return w
}

// mutationEffect ends the test with the marker by which scripts/srcmut knows
// that the test failed for the right reason.
func mutationEffect(t *testing.T, marker, format string, args ...any) {
	t.Helper()
	t.Logf(format, args...)
	t.Fatalf("MUTATION-EFFECT %s", marker)
}

func requirePlain401(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != 401 || strings.TrimSpace(w.Body.String()) != clientAuth {
		t.Errorf("got %d %s; want the plain 401", w.Code, w.Body)
	}
}

const v1Body = `{"client_id":"some-other-name","commands":[{"server":"web","cmd":"true","ttl_seconds":60,"host_key_fp":"SHA256:x"}]}`

func (f machineFixture) signV1(t *testing.T, key string) string {
	t.Helper()
	w := f.do(key, "POST", "/v1/sign", []byte(v1Body))
	var accepted signAcceptedResponse
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &accepted) != nil {
		t.Fatalf("sign: %d %s", w.Code, w.Body)
	}
	return accepted.RequestID
}

func (f machineFixture) submitBody(t *testing.T, sub string, id int) []byte {
	t.Helper()
	return approvalHTTPBody(t, aw.HostedSubmitBody{ApprovalProto: 1, RequesterSub: sub, Draft: approvalDraftAt(id, f.clock.Wall())})
}

func (f machineFixture) submitV2(t *testing.T, key, sub string, id int) {
	t.Helper()
	approvalHTTPResponse(t, aw.KindSubmit, f.do(key, "POST", aw.HostedRoot, f.submitBody(t, sub, id)))
}

func (f machineFixture) read(t *testing.T, client string, id int) *sqlitestore.V2Row {
	t.Helper()
	return f.readKey(t, sqlitestore.V2Key{ClientID: client, RequestID: statetest.ID(id)})
}

func (f machineFixture) readKey(t *testing.T, key sqlitestore.V2Key) *sqlitestore.V2Row {
	t.Helper()
	row, err := f.db.ReadV2(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func (f machineFixture) assisted(t *testing.T, client string, id int) *sqlitestore.V2Row {
	t.Helper()
	return f.assistedKey(t, sqlitestore.V2Key{ClientID: client, RequestID: statetest.ID(id)})
}

func (f machineFixture) assistedKey(t *testing.T, key sqlitestore.V2Key) *sqlitestore.V2Row {
	t.Helper()
	if _, _, err := f.e.mutate(context.Background(), key, ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	return f.readKey(t, key)
}

// decide votes on a v2 request through the engine, by an operator who owns
// nothing, and hands the audit lines over, so that a claim is ready.
func (f machineFixture) decide(t *testing.T, client string, id int, decision string) ap.Claim {
	t.Helper()
	planHash := f.decideKey(t, sqlitestore.V2Key{ClientID: client, RequestID: statetest.ID(id)}, decision)
	return ap.Claim{Token: statetest.Token(statetest.ID(id)), PlanHash: planHash}
}

// decideKey is decide for any key. It returns the hash of the plan.
func (f machineFixture) decideKey(t *testing.T, key sqlitestore.V2Key, decision string) string {
	t.Helper()
	row := f.assistedKey(t, key)
	header := row.Record.Header
	if _, err := f.e.Vote(context.Background(), row.Key, ap.CastVote{Operator: "operator", Decision: decision, Authn: "session", Flags: ap.VoteFlags{DenyVeto: true},
		Hosted: &ap.HostedTap{PlanHash: header.PlanHash, Revision: 1, Digest: header.Assist.Digest, Actions: ap.ActionsAt(1)}}); err != nil {
		t.Fatal(err)
	}
	header = f.readKey(t, key).Record.Header
	if header.Decision == nil {
		t.Fatal("no decision")
	}
	if _, _, err := f.e.mutate(context.Background(), row.Key, ap.Flush{Through: header.OutboxSeq}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	f.e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
		return []string{approvalHTTPSignature}, nil
	})
	return header.PlanHash
}

func claimBody(t *testing.T, claim ap.Claim) []byte {
	return approvalHTTPBody(t, aw.HostedClaimBody{ApprovalProto: 1, ClaimToken: hex.EncodeToString(claim.Token[:]), PlanHash: claim.PlanHash})
}

func reportBody(t *testing.T, claim ap.Claim) []byte {
	report := approvalReport(claim).Body
	return approvalHTTPBody(t, aw.HostedReportBody{ApprovalProto: 1, ClaimToken: hex.EncodeToString(claim.Token[:]), PlanHash: claim.PlanHash,
		Report: aw.Report{ReportSequence: 1, Steps: report.Steps, Class: report.Class, ExecutedOrdinals: report.ExecutedOrdinals, Partial: report.Partial, ResultDigest: report.ResultDigest}})
}

func (f machineFixture) session(t *testing.T, operator string) *store.Session {
	t.Helper()
	ctx := context.Background()
	// The store compares sessions with the real time, the server with the clock's.
	session := &store.Session{ID: "session-" + operator, UserID: operator, CreatedAt: f.clock.Wall(), ExpiresAt: statetest.T0.AddDate(100, 0, 0)}
	if _, err := f.db.GetSession(ctx, session.ID); err != nil {
		if err := f.db.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	return session
}

// vote sends operator's vote through the page's route, with a session.
func (f machineFixture) vote(t *testing.T, operator, decision, path string, binding ap.ChallengeBinding, expires time.Time) *httptest.ResponseRecorder {
	t.Helper()
	session := f.session(t, operator)
	challenge, err := f.s.Human.issueVoteChallenge(context.WithValue(context.Background(), voteSessionContextKey{}, voteSession{ID: session.ID, ExpiresAt: session.ExpiresAt}), binding, expires)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"challenge": challenge.Challenge})
	r := httptest.NewRequest("POST", path+"/"+decision, bytes.NewReader(body))
	r.Header.Set("Origin", "https://localhost")
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: session.ID})
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	return w
}

func (f machineFixture) voteV2(t *testing.T, operator, decision, client string, id int) *httptest.ResponseRecorder {
	t.Helper()
	row := f.read(t, client, id)
	return f.vote(t, operator, decision, "/ui/v2/request/"+row.RecordHandle, v2VoteBinding(row, operator), row.Record.Header.RequestExpiresAt)
}

// putV1 stores an open v1 request in the time of the fixture's clock.
func (f machineFixture) putV1(t *testing.T, id, client, key string) {
	t.Helper()
	now := f.clock.Wall()
	expires := now.Add(time.Hour)
	if err := f.db.Insert(context.Background(), &store.Request{RequestID: id, ClientID: client, ClientTokenSHA256: tokenSHA256(key), Status: store.StatusPending,
		Commands: []byte(`[{"server":"web","cmd":"true","ttl_seconds":60,"host_key_fp":"SHA256:x"}]`), CreatedAt: now, ExpiresAt: &expires, RequiredApprovals: 1}); err != nil {
		t.Fatal(err)
	}
}

func (f machineFixture) v1(t *testing.T, id string) *store.Request {
	t.Helper()
	row, err := f.db.GetByID(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func (f machineFixture) voteV1(t *testing.T, operator, decision, id string) *httptest.ResponseRecorder {
	t.Helper()
	row := f.v1(t, id)
	return f.vote(t, operator, decision, "/ui/request/"+id, legacyVoteBinding(row, operator), *row.ExpiresAt)
}

// --- The import at start-up ---

func TestImport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := statetest.T0
	const textTaken = `the key file was already taken as client "client". Keep --machine-client-id client, or revoke it on the clients page and start with a new name and a new key. With the policy plane, keep the name and use --add-client.`
	const textUsed = `the key in the key file was used before, by client "client". Put a new one there: openssl rand -base64 32.`
	type state struct {
		start func(name, key, wantErr string) string // returns the log
		db    *sqlitestore.DB
		opens func(key, want string)
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, run := range map[string]func(*testing.T, state){
		"new name, no operator": func(t *testing.T, s state) {
			if out := s.start("client", "k1", ""); !strings.Contains(out, "machine clients: client (owner client, from the key file)\n") {
				t.Errorf("log: %s", out)
			}
			s.opens("k1", "client")
			s.opens("k2", "")
		},
		"another client from the key file": func(t *testing.T, s state) {
			s.start("client", "k1", "")
			s.start("other", "k2", textTaken)
			s.opens("k1", "client")
			s.opens("k2", "")
		},
		"a client added by command": func(t *testing.T, s state) {
			must(t, s.db.AddMachineClient(ctx, "laptop", tokenSHA256("k1"), "other", now))
			s.start("laptop", "k2", "added by command")
			s.opens("k2", "")
		},
		"only another case": func(t *testing.T, s state) {
			must(t, s.db.AddMachineClient(ctx, "Laptop", tokenSHA256("k1"), "other", now))
			s.start("laptop", "k2", "upper and lower case")
			s.opens("k2", "")
		},
		"revoked": func(t *testing.T, s state) {
			s.start("client", "k1", "")
			must(t, s.db.RevokeMachineClient(ctx, "client", "root", now, nil))
			for _, key := range []string{"k1", "k2"} {
				out := s.start("client", key, "")
				if !strings.Contains(out, "machine client client is revoked for good") || !strings.Contains(out, "machine clients: none") {
					t.Errorf("log: %s", out)
				}
				s.opens(key, "")
			}
			s.start("another", "k1", textUsed)
			s.start("another", "k3", "")
			s.opens("k3", "another")
		},
		"same file again": func(t *testing.T, s state) {
			s.start("client", "k1", "")
			s.start("client", "k1", "")
			s.opens("k1", "client")
			must(t, s.db.RotateMachineClient(ctx, "client", tokenSHA256("rotated"), now))
			if out := s.start("client", "k1", ""); strings.Contains(out, "uses the key in the key file") {
				t.Errorf("notice after the rotation: %s", out)
			}
			s.opens("rotated", "client")
			s.opens("k1", "")
		},
		"the current token, then a rotation": func(t *testing.T, s state) {
			s.start("client", "k1", "")
			must(t, s.db.RotateMachineClient(ctx, "client", tokenSHA256("rotated"), now))
			s.start("client", "rotated", "")
			s.opens("rotated", "client")
			must(t, s.db.RotateMachineClient(ctx, "client", tokenSHA256("again"), now))
			s.start("client", "rotated", "")
			s.opens("again", "client")
			s.opens("rotated", "")
		},
		"a key used before": func(t *testing.T, s state) {
			s.start("client", "k1", "")
			s.start("client", "k2", "")
			s.start("client", "k1", textUsed)
			s.opens("k1", "")
			s.opens("k2", "client")
		},
		"a new key in the file": func(t *testing.T, s state) {
			s.start("client", "k1", "")
			s.start("client", "k2", "")
			s.opens("k2", "client")
			s.opens("k1", "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, db, _ := approvalEngineFixture(t, true)
			createCancelAdmin(t, db)
			start := func(name, key, wantErr string) string {
				t.Helper()
				var out bytes.Buffer
				config := machineConfig(t, db, key)
				config.MachineClientID, config.Logger = name, log.New(&out, "", 0)
				s, err := New(config)
				if wantErr != "" {
					if err == nil {
						mutationEffect(t, "used-key-let-in", "started as %s; want %s", name, wantErr)
					}
					if !strings.Contains(err.Error(), wantErr) || s != nil {
						t.Errorf("start as %s: %v, %v; want %s", name, s, err, wantErr)
					}
				} else if err != nil {
					t.Fatalf("start as %s: %v", name, err)
				}
				return out.String()
			}
			run(t, state{start: start, db: db, opens: func(key, want string) {
				t.Helper()
				got, err := db.MachineClientByToken(ctx, tokenSHA256(key))
				if want == "" && got != "" {
					mutationEffect(t, "retired-key-opens", "%s opens %q", key, got)
				}
				if got != want || (want == "") != errors.Is(err, store.ErrNotFound) {
					t.Errorf("%s opens %q, %v; want %q", key, got, err, want)
				}
			}})
		})
	}
}

func TestFirstKeyNotice(t *testing.T) {
	t.Parallel()
	revoked := statetest.T0
	want := "alice uses the key in the key file. Other machines that have that key count as this client, and other people can approve their own requests. If any do, give each its own key, then rotate this one."
	for _, tc := range []struct {
		client sqlitestore.MachineClient
		want   string
	}{
		{sqlitestore.MachineClient{ID: "alice", FromKeyFile: true, FirstKey: true}, want},
		{sqlitestore.MachineClient{ID: "alice", FromKeyFile: true}, ""},
		{sqlitestore.MachineClient{ID: "alice", FromKeyFile: true, FirstKey: true, RevokedAt: &revoked}, ""},
	} {
		if got := FirstKeyNotice(tc.client); got != tc.want {
			t.Errorf("%+v: %q", tc.client, got)
		}
	}

	_, db, _ := approvalEngineFixture(t, true)
	if err := db.AddMachineClient(context.Background(), "laptop", tokenSHA256("k"), "other", revoked); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	config := machineConfig(t, db, "typed")
	config.Logger = log.New(&out, "", 0)
	if _, err := New(config); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"client uses the key in the key file", "laptop (owner other)", "client (owner client, from the key file)", "isn't 32 random bytes"} {
		if strings.Count(out.String(), part) != 1 {
			t.Errorf("log lacks %q once:\n%s", part, out.String())
		}
	}
	if strings.Contains(out.String(), "still uses the first key") {
		t.Errorf("log still claims first key:\n%s", out.String())
	}
	if strings.Contains(out.String(), "laptop uses") {
		t.Error("the notice is for keys from the file only")
	}

	// After rotating and putting the rotated key in the key file, the notice stays accurate.
	if err := db.RotateMachineClient(context.Background(), "client", tokenSHA256("rotated-key"), revoked); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	rotatedCfg := machineConfig(t, db, "rotated-key")
	rotatedCfg.Logger = log.New(&out, "", 0)
	if _, err := New(rotatedCfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "client uses the key in the key file") || strings.Contains(out.String(), "still uses the first key") {
		t.Errorf("after writing rotated key to key file:\n%s", out.String())
	}
}

func TestMachineClientsLineIsBounded(t *testing.T) {
	t.Parallel()
	clients := []sqlitestore.MachineClient{{ID: "nobody's", FromKeyFile: true}}
	for i := range clientsShown + 2 {
		clients = append(clients, sqlitestore.MachineClient{ID: fmt.Sprint("m", i), Owner: "bob"})
	}
	line := machineClientsLine(clients)
	if !strings.HasPrefix(line, "machine clients: nobody's (no owner, from the key file), m0 (owner bob), ") || !strings.HasSuffix(line, " and 3 more") || strings.Contains(line, fmt.Sprintf("m%d ", clientsShown)) {
		t.Fatal(line)
	}
}

// Requests from before the upgrade stay with the first client, which goes on
// with the same key.
func TestUpgradeKeepsOpenRecords(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	open := func() *sqlitestore.DB {
		t.Helper()
		db, err := sqlitestore.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return db
	}
	clock := elapsedtest.NewFake(statetest.T0)
	engine := func(db *sqlitestore.DB) *ApprovalV2Engine {
		t.Helper()
		e, err := NewApprovalV2Engine(ApprovalV2Config{Store: db, Clock: clock, Freezer: &approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshot{}})
		if err != nil {
			t.Fatal(err)
		}
		approvalWorkerSink(e)
		return e
	}
	db := open()
	for _, id := range []string{"operator", "client"} {
		if err := db.CreateUser(ctx, &store.User{ID: id, Username: id, Role: "operator"}); err != nil {
			t.Fatal(err)
		}
	}
	f := machineFixture{e: engine(db), db: db, clock: clock}
	for id := 1; id <= 3; id++ { // pending, approved, claimed
		submitApproval(t, f.e, id)
	}
	approved := f.decide(t, "client", 2, ap.VoteApprove)
	claimed := f.decide(t, "client", 3, ap.VoteApprove)
	if a, err := f.e.Claim(ctx, approvalKey(3), claimed); err != nil || a.Claim != ap.ClaimSignatures {
		t.Fatalf("claim: %+v, %v", a, err)
	}
	f.putV1(t, "r-pending", "client", "")
	f.putV1(t, "r-approved", "client", "")
	if err := db.UpdateStatus(ctx, "r-approved", store.StatusApproved, []byte(`[{"cmd":"true","sig":"v1-signature"}]`), "operator"); err != nil {
		t.Fatal(err)
	}
	execSQL(t, db, `DROP TABLE machine_clients`, `DROP TABLE machine_client_keys`, `DROP INDEX idx_requests_client`, `DELETE FROM schema_migrations WHERE version = 12`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	f.db = open()
	t.Cleanup(func() { f.db.Close() })
	f.e = engine(f.db)
	f.e.config.Minter = approvalMintFunc(func(context.Context, ap.ApprovalPlanV1, ap.MintSpec) ([]string, error) {
		return []string{approvalHTTPSignature}, nil
	})
	f.serve(t, clientKey)
	if resp := approvalHTTPResponse(t, aw.KindList, f.do(clientKey, "GET", listTarget, nil)); len(resp.Summaries) != 3 {
		t.Fatalf("list: %+v", resp.Summaries)
	}
	for id, claim := range map[int]ap.Claim{2: approved, 3: claimed} {
		resp := approvalHTTPResponse(t, aw.KindClaim, f.do(clientKey, "POST", aw.HostedRoot+"/"+statetest.ID(id)+"/claim", claimBody(t, claim)))
		if resp.Claim.Status != ap.ClaimSignatures || len(resp.Claim.Signatures) != 1 {
			t.Errorf("claim %d: %+v", id, resp.Claim)
		}
	}
	f.assisted(t, "client", 1)
	if w := f.voteV2(t, "operator", "approve", "client", 1); w.Code != 200 || f.read(t, "client", 1).Record.Header.Decision == nil {
		t.Errorf("vote on the pending one: %d %s", w.Code, w.Body)
	}
	if w := f.do(clientKey, "GET", "/v1/poll/r-approved", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "v1-signature") {
		t.Errorf("v1 approved: %d %s", w.Code, w.Body)
	}
	if w := f.do(clientKey, "GET", "/v1/poll/r-pending", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"timeout"`) {
		t.Errorf("v1 pending: %d %s", w.Code, w.Body)
	}
}

// --- Who is asking ---

func TestClientByToken(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	list := func(key string) *httptest.ResponseRecorder { return f.do(key, "GET", listTarget, nil) }
	for _, key := range []string{clientKey, laptopKey} {
		if w := list(key); w.Code != 200 {
			t.Errorf("%s: %d %s", key, w.Code, w.Body)
		}
	}
	// Neither an unknown key nor the hash that the database holds opens anything.
	for _, key := range []string{"", "nope", tokenSHA256(clientKey), clientKey + " "} {
		for _, target := range []string{listTarget, "/v1/audit", "/v1/poll/x"} {
			requirePlain401(t, f.do(key, "GET", target, nil))
		}
	}
	f.rotate(t, "laptop", "key-new")
	requirePlain401(t, list(laptopKey))
	if w := list("key-new"); w.Code != 200 {
		t.Errorf("after the rotation: %d", w.Code)
	}
	f.revoke(t, "laptop")
	requirePlain401(t, list("key-new"))
	if w := list(clientKey); w.Code != 200 {
		t.Errorf("the other client: %d", w.Code)
	}
	f.exec(t, `ALTER TABLE machine_clients RENAME TO gone`)
	for _, target := range []string{listTarget, "/v1/audit", "/v1/poll/x"} {
		if w := f.do(clientKey, "GET", target, nil); w.Code != 503 || strings.Contains(w.Body.String(), "gone") || strings.Contains(w.Body.String(), "SQL") {
			t.Errorf("%s with a broken database: %d %s", target, w.Code, w.Body)
		}
	}
}

func TestSignStoresCredentialName(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	for key, want := range map[string]string{clientKey: "client", laptopKey: "laptop"} {
		if got := f.v1(t, f.signV1(t, key)).ClientID; got != want {
			t.Errorf("stored %q, want %q", got, want)
		}
	}
	if w := f.do(laptopKey, "POST", "/v1/sign", []byte(strings.Replace(v1Body, "some-other-name", "", 1))); w.Code != 400 {
		t.Errorf("without client_id: %d", w.Code)
	}
}

func TestPollOwnRequestsOnly(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	f.s.PollWait = 10 * time.Second
	pending := f.signV1(t, clientKey)
	approved := f.signV1(t, clientKey)
	if err := f.db.UpdateStatus(context.Background(), approved, store.StatusApproved, []byte(`[{"cmd":"true","sig":"secret-signature"}]`), "operator"); err != nil {
		t.Fatal(err)
	}
	unknown := f.do(laptopKey, "GET", "/v1/poll/unknown", nil)
	for _, id := range []string{pending, approved} {
		begin := time.Now()
		w := f.do(laptopKey, "GET", "/v1/poll/"+id, nil)
		if w.Code == 200 {
			mutationEffect(t, "foreign-poll", "another client's request: %s", w.Body)
		}
		if w.Code != 404 || w.Body.String() != unknown.Body.String() || !reflect.DeepEqual(w.Header(), unknown.Header()) {
			t.Errorf("another client's request: %d %s; unknown: %d %s", w.Code, w.Body, unknown.Code, unknown.Body)
		}
		if took := time.Since(begin); took > 5*time.Second {
			t.Errorf("the answer took %v and shows that the id exists", took)
		}
	}
	if w := f.do(clientKey, "GET", "/v1/poll/"+approved, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "secret-signature") {
		t.Errorf("own request: %d %s", w.Code, w.Body)
	}
}

// A machine shut out while it waits gets no answer from that wait.
func TestWaitsCheckAgain(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*testing.T, machineFixture){
		"revoked": func(t *testing.T, f machineFixture) { f.revoke(t, "laptop") },
		"rotated": func(t *testing.T, f machineFixture) { f.rotate(t, "laptop", "key-new") },
		"error": func(t *testing.T, f machineFixture) {
			f.exec(t, `ALTER TABLE machine_clients RENAME TO gone`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newMachineFixture(t)
			f.s.PollWait = 20 * time.Second
			v1 := f.signV1(t, laptopKey)
			f.submitV2(t, laptopKey, "", 1)
			waitBody := approvalHTTPBody(t, aw.HostedWaitBody{ApprovalProto: 1, RequestIDs: []string{statetest.ID(1)}, WaitSeconds: 20})
			answers := make([]*httptest.ResponseRecorder, 2)
			var done sync.WaitGroup
			done.Add(2)
			go func() { defer done.Done(); answers[0] = f.do(laptopKey, "GET", "/v1/poll/"+v1, nil) }()
			go func() {
				defer done.Done()
				answers[1] = f.do(laptopKey, "POST", aw.HostedRoot+"/wait", waitBody)
			}()
			// Both are let in before the client is shut out.
			f.awaitWaiter(t)
			time.Sleep(200 * time.Millisecond)
			end(t, f)
			if err := f.db.UpdateStatus(context.Background(), v1, store.StatusApproved, []byte(`[{"cmd":"true","sig":"secret-signature"}]`), "operator"); err != nil {
				t.Fatal(err)
			}
			if err := f.e.endRecord(context.Background(), f.read(t, "laptop", 1).Key, "root", ""); err != nil {
				t.Fatal(err)
			}
			done.Wait()
			for i, w := range answers {
				if w.Code == 200 {
					mutationEffect(t, []string{"poll-not-rechecked", "wait-not-rechecked"}[i], "after the wait: %s", w.Body)
				}
				if name != "error" {
					requirePlain401(t, w)
				} else if w.Code != 503 {
					t.Errorf("wait %d: %d %s", i, w.Code, w.Body)
				}
				if strings.Contains(w.Body.String(), "secret-signature") || strings.Contains(w.Body.String(), "canceled") {
					t.Errorf("wait %d still answered: %s", i, w.Body)
				}
			}
		})
	}
}

func (f machineFixture) awaitWaiter(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.e.mu.Lock()
		n := len(f.e.waiters)
		f.e.mu.Unlock()
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("nobody waits")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAuditOwnRequestsOnly(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	want := map[string]string{clientKey: f.signV1(t, clientKey), laptopKey: f.signV1(t, laptopKey)}
	for key, id := range want {
		var audit auditResponse
		w := f.do(key, "GET", "/v1/audit", nil)
		if err := json.Unmarshal(w.Body.Bytes(), &audit); err != nil || len(audit.Entries) != 1 || audit.Entries[0].RequestID != id {
			t.Errorf("%s: %d %s", key, w.Code, w.Body)
		}
	}
	for range 599 {
		f.s.machineAuditLimit.allow("client", 600)
	}
	if w := f.do(clientKey, "GET", "/v1/audit", nil); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Errorf("601st call: %d", w.Code)
	}
	if w := f.do(laptopKey, "GET", "/v1/audit", nil); w.Code != 200 {
		t.Errorf("the other client: %d", w.Code)
	}
}

// The same user id on two machines, and the same request id, are two requests.
func TestSameUIDTwoClients(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	const sub = "local-uid:1000"
	f.submitV2(t, clientKey, sub, 1)
	target := aw.HostedRoot + "/" + statetest.ID(1) + "?requester_sub=" + strings.ReplaceAll(sub, ":", "%3A")
	approvalHTTPError(t, f.do(laptopKey, "GET", target, nil), ap.CodeNotFound)
	claim := ap.Claim{Token: statetest.Token(statetest.ID(1)), PlanHash: strings.Repeat("a", 64)}
	foreign := approvalHTTPBody(t, aw.HostedClaimBody{ApprovalProto: 1, RequesterSub: sub, ClaimToken: hex.EncodeToString(claim.Token[:]), PlanHash: claim.PlanHash})
	approvalHTTPError(t, f.do(laptopKey, "POST", aw.HostedRoot+"/"+statetest.ID(1)+"/claim", foreign), ap.CodeNotFound)

	f.submitV2(t, laptopKey, sub, 1)
	for _, client := range []string{"client", "laptop"} {
		row, err := f.db.ReadV2(context.Background(), sqlitestore.V2Key{ClientID: client, SubPrincipal: sub, RequestID: statetest.ID(1)})
		if err != nil || row.Record.Payload.Plan.RequesterPrincipal != client {
			t.Errorf("%s: %+v, %v", client, row, err)
		}
	}
}

func TestLimitsPerClient(t *testing.T) {
	t.Parallel()
	f := newMachineFixture(t)
	for range 120 {
		f.s.machineSubmitLimit.allow("client", 120)
	}
	for range 600 {
		f.s.machinePollLimit.allow("client", 600)
	}
	if w := f.do(clientKey, "POST", "/v1/sign", []byte(v1Body)); w.Code != 429 {
		t.Errorf("121st submit: %d", w.Code)
	}
	if w := f.do(clientKey, "GET", "/v1/poll/x", nil); w.Code != 429 {
		t.Errorf("601st poll: %d", w.Code)
	}
	f.signV1(t, laptopKey)
	if w := f.do(laptopKey, "GET", "/v1/poll/x", nil); w.Code != 404 {
		t.Errorf("the other client's poll: %d", w.Code)
	}
	for range 600 {
		if w := f.do(clientKey, "GET", listTarget, nil); w.Code != 200 {
			t.Fatalf("v2: %d", w.Code)
		}
	}
	approvalHTTPError(t, f.do(clientKey, "GET", listTarget, nil), ap.CodeBusy)
	if w := f.do(laptopKey, "GET", listTarget, nil); w.Code != 200 {
		t.Errorf("the other client on v2: %d", w.Code)
	}
	// A guess is refused before it is counted, so it can't fill the map.
	f.do("guess", "GET", listTarget, nil)
	if len(f.s.machinePollLimit.windows) != 2 {
		t.Errorf("windows: %d", len(f.s.machinePollLimit.windows))
	}
}

func TestNilMachineClientsUnchanged(t *testing.T) {
	t.Parallel()
	_, db, _ := approvalEngineFixture(t, true)
	config := machineConfig(t, db, clientKey)
	config.MachineClients = nil
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	f := machineFixture{s: s, db: db}
	if clients, err := db.ListMachineClients(context.Background()); err != nil || len(clients) != 0 {
		t.Fatalf("clients stored: %+v, %v", clients, err)
	}
	requirePlain401(t, f.do("nope", "GET", "/v1/audit", nil))
	if w := f.do(clientKey, "POST", "/v1/sign", []byte(v1Body)); w.Code != 403 {
		t.Errorf("another client_id: %d", w.Code)
	}
	if w := f.do(clientKey, "POST", "/v1/sign", []byte(strings.Replace(v1Body, "some-other-name", "client", 1))); w.Code != 202 {
		t.Errorf("the configured client_id: %d %s", w.Code, w.Body)
	}
	if err := db.Insert(context.Background(), &store.Request{RequestID: "older-name", ClientID: "older", Status: store.StatusPending, Commands: []byte(`[]`)}); err != nil {
		t.Fatal(err)
	}
	if w := f.do(clientKey, "GET", "/v1/poll/older-name", nil); w.Code != 200 {
		t.Errorf("poll: %d", w.Code)
	}
	for range 601 {
		if w := f.do(clientKey, "GET", "/v1/audit", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "older-name") {
			t.Fatalf("audit: %d %s", w.Code, w.Body)
		}
	}
}

type wrappedStore struct{ *sqlitestore.DB }

func TestMachineClientsMustBeStore(t *testing.T) {
	t.Parallel()
	_, db, _ := approvalEngineFixture(t, true)
	_, other, _ := approvalEngineFixture(t, true)
	for name, st := range map[string]store.Store{"another database": other, "wrapped": wrappedStore{db}, "wrapped by pointer": &wrappedStore{db}} {
		config := machineConfig(t, db, clientKey)
		config.Store = st
		if _, err := New(config); !errors.Is(err, ErrMachineClientsStore) {
			t.Errorf("%s: %v", name, err)
		}
	}
	config := machineConfig(t, db, clientKey)
	config.MachineClientID, config.Auth = "", AuthConfig{}
	if _, err := New(config); !errors.Is(err, ErrNoMachineClientID) {
		t.Errorf("no name: %v", err)
	}
	for _, database := range []*sqlitestore.DB{db, other} {
		if clients, err := database.ListMachineClients(context.Background()); err != nil || len(clients) != 0 {
			t.Errorf("a refused start stored clients: %+v, %v", clients, err)
		}
	}

	s, err := New(machineConfig(t, db, clientKey))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	ordinary := OrdinaryConfig{Validity: ap.ValidityMin, Retention: time.Hour, ReportHorizon: ap.ReportHorizonMin, LegacyTTL: time.Hour, AssistTimeout: time.Second, MaxFullRows: 10, MaxRows: 10}
	core, sink := machineTestCore(t), signerkit.NewAppendOnlySink(io.Discard)
	if err := s.StartApprovals(other, core, sink, ordinary); !errors.Is(err, ErrMachineClientsStore) {
		t.Errorf("StartApprovals on another database: %v", err)
	}
	engine, err := NewApprovalV2Engine(ApprovalV2Config{Store: db, Clock: elapsedtest.NewFake(statetest.T0), Freezer: &approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshot{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AttachApprovals(engine); !errors.Is(err, ErrMachineClientsStore) {
		t.Errorf("an engine without the clients: %v", err)
	}
	if err := s.StartApprovals(db, core, sink, ordinary); err != nil {
		t.Fatal(err)
	}
	if e := s.currentOrdinaryEngine(); e.config.MachineClients != db || s.Human.Engine.MachineClients != db {
		t.Error("the engines don't know the clients")
	}

	machineOnlyCfg := machineConfig(t, db, clientKey)
	machineOnlyCfg.Auth = AuthConfig{}
	am, err := NewAuthManager(db, machineConfig(t, db, clientKey).Auth)
	if err != nil {
		t.Fatal(err)
	}
	v1WithoutClients, err := NewApprovalEngine(db, core)
	if err != nil {
		t.Fatal(err)
	}
	v1OtherDB, err := NewApprovalEngine(db, core)
	if err != nil {
		t.Fatal(err)
	}
	v1OtherDB.MachineClients = other
	for name, engine := range map[string]*ApprovalEngine{
		"nil engine":           nil,
		"engine without DB":    v1WithoutClients,
		"engine on another DB": v1OtherDB,
	} {
		machineOnly, err := New(machineOnlyCfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { machineOnly.Close() })
		var panicked any
		func() {
			defer func() { panicked = recover() }()
			machineOnly.AttachHuman(&HumanAPI{Auth: am, Engine: engine, Store: db})
		}()
		err, ok := panicked.(error)
		if !ok || !errors.Is(err, ErrMachineClientsStore) {
			t.Errorf("AttachHuman with %s: panic = %v (%T); want ErrMachineClientsStore", name, panicked, panicked)
		}
		if machineOnly.Human != nil {
			t.Errorf("AttachHuman with %s mounted human plane despite refusal", name)
		}
		if name == "engine without DB" && engine.MachineClients != nil {
			t.Errorf("AttachHuman silently repaired Engine.MachineClients")
		}
	}
	machineOnly, err := New(machineOnlyCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { machineOnly.Close() })
	v1WithoutClients.MachineClients = db
	machineOnly.AttachHuman(&HumanAPI{Auth: am, Engine: v1WithoutClients, Store: db})
	if machineOnly.Human == nil || machineOnly.Human.Engine.MachineClients != db {
		t.Error("AttachHuman with matching MachineClients failed to mount")
	}
}

// --- The policy plane ---

func TestPolicyConfiguredClientOnly(t *testing.T) {
	t.Parallel()
	reached := 0
	server, engine := newPolicyRouteServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := engine.Readiness().SetReady(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, db, _ := approvalEngineFixture(t, true)
	if _, err := db.ImportMachineClient(context.Background(), "machine", tokenSHA256("secret"), statetest.T0); err != nil {
		t.Fatal(err)
	}
	if err := db.AddMachineClient(context.Background(), "laptop", tokenSHA256(laptopKey), "other", statetest.T0); err != nil {
		t.Fatal(err)
	}
	if err := db.AddAgentClient(context.Background(), "ci", tokenSHA256("sgm_ci"), "other", statetest.T0); err != nil {
		t.Fatal(err)
	}
	server.machineClients = db
	f := machineFixture{s: server, db: db}
	for _, tc := range []struct{ method, target string }{
		{"POST", "/v2/policy/base-manifests"},
		{"GET", "/v2/policy/base-manifests/pm_11111111111111111111111111111111"},
	} {
		if w := f.do(laptopKey, tc.method, tc.target, nil); w.Code != 404 || reached != 0 {
			t.Errorf("another client: %d %s", w.Code, w.Body)
		}
		requirePlain401(t, f.do("nope", tc.method, tc.target, nil))
		requirePlain401(t, f.do("sgm_ci", tc.method, tc.target, nil))
		if w := f.do("secret", tc.method, tc.target, nil); w.Code != 204 || reached != 1 {
			t.Errorf("the configured client: %d %s", w.Code, w.Body)
		}
		reached = 0
	}
	if _, counted := server.policyPostLimit.windows["laptop"]; counted {
		t.Error("another client was counted")
	}
}

// admitPolicy sends input's request in, so that it waits for votes.
func admitPolicy(t *testing.T, engine *PolicyEngine, input policystore.BeginInput) policystore.BeginResult {
	t.Helper()
	decoded, err := policywire.DecodeRequest(input.CanonicalRequest)
	if err != nil {
		t.Fatal(err)
	}
	begin, err := engine.Admit(context.Background(), PolicyAdmissionInput{Principal: "machine", CanonicalRequest: input.CanonicalRequest, Decoded: decoded})
	if err != nil || begin.Request == nil {
		t.Fatalf("admit: %+v, %v", begin, err)
	}
	return begin
}

// The owner of the configured client is the operator with its name, whom the
// voter list leaves out.
func TestPolicyVotersExcludeOwner(t *testing.T) {
	t.Parallel()
	database, policies, core, audit, input := newHostedPolicyHarness(t, 1)
	ctx := context.Background()
	imported, err := database.ImportMachineClient(ctx, "machine", tokenSHA256("secret"), input.Now)
	if err != nil || imported.Owner != "machine" {
		t.Fatalf("import: %+v, %v", imported, err)
	}
	engine := newTestEngine(t, policies, core, audit, input.Now, nil)
	begin := admitPolicy(t, engine, input)
	vote := policystore.VoteInput{ReviewID: begin.Request.ReviewID, Operator: imported.Owner, Decision: policystore.DecisionApprove, AuthnMethod: policystore.AuthnSession, Now: input.Now}
	if _, err := engine.Vote(ctx, vote); !errors.Is(err, policystore.ErrNotEligible) {
		t.Fatalf("the owner's vote: %v", err)
	}
	vote.Operator = "voter"
	if _, err := engine.Vote(ctx, vote); err != nil {
		t.Fatalf("the voter's vote: %v", err)
	}
}

func TestPolicyVoteRefusedAfterRevoke(t *testing.T) {
	t.Parallel()
	database, policies, core, audit, input := newHostedPolicyHarness(t, 1)
	ctx := context.Background()
	if _, err := database.ImportMachineClient(ctx, "machine", tokenSHA256("secret"), input.Now); err != nil {
		t.Fatal(err)
	}
	engine := newTestEngine(t, policies, core, audit, input.Now, nil)
	begin := admitPolicy(t, engine, input)
	if err := database.RevokeMachineClient(ctx, "machine", "voter", input.Now, nil); err != nil {
		t.Fatal(err)
	}
	_, archive := testPolicyArchive(t)
	t.Cleanup(func() { archive.Close() })
	handler, err := newPolicyHumanHandler(engine, archive, &HumanAPI{Auth: &AuthManager{cfg: AuthConfig{RPOrigins: []string{"https://signer.example.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, decision := range []string{"approve", "deny"} {
		w := policyHumanRequest(t, handler, http.MethodPost, "/ui/policy/requests/"+begin.Request.ReviewID+"/"+decision, "{}")
		if w.Code != 409 || !strings.Contains(w.Body.String(), "requester_revoked") {
			t.Errorf("%s: %d %s", decision, w.Code, w.Body)
		}
	}
	if page, err := policies.ListVotes(ctx, begin.Request.Key(), nil, 10); err != nil || len(page.Votes) != 0 {
		t.Errorf("votes: %+v, %v", page.Votes, err)
	}
}

type hookBodyReader struct {
	reader io.Reader
	once   sync.Once
	hook   func()
}

func (r *hookBodyReader) Read(p []byte) (int, error) {
	r.once.Do(r.hook)
	return r.reader.Read(p)
}

func TestPolicyPostRechecksCaller(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		hook       func(t *testing.T, db *sqlitestore.DB, now time.Time)
		wantStatus int
		wantAdmit  bool
	}{
		"revoked while reading body": {
			hook: func(t *testing.T, db *sqlitestore.DB, now time.Time) {
				if err := db.RevokeMachineClient(context.Background(), "machine", "voter", now, nil); err != nil {
					t.Error(err)
				}
			},
			wantStatus: http.StatusUnauthorized,
		},
		"rotated while reading body": {
			hook: func(t *testing.T, db *sqlitestore.DB, now time.Time) {
				if err := db.RotateMachineClient(context.Background(), "machine", tokenSHA256("rotated"), now); err != nil {
					t.Error(err)
				}
			},
			wantStatus: http.StatusUnauthorized,
		},
		"database unavailable while reading body": {
			hook: func(t *testing.T, db *sqlitestore.DB, _ time.Time) {
				execSQL(t, db, `ALTER TABLE machine_clients RENAME TO gone`)
			},
			wantStatus: http.StatusServiceUnavailable,
		},
		"still valid": {
			hook:       func(*testing.T, *sqlitestore.DB, time.Time) {},
			wantStatus: http.StatusAccepted,
			wantAdmit:  true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			database, policies, core, audit, input := newHostedPolicyHarness(t, 1)
			ctx := context.Background()
			if _, err := database.ImportMachineClient(ctx, "machine", tokenSHA256("secret"), input.Now); err != nil {
				t.Fatal(err)
			}
			engine := newTestEngine(t, policies, core, audit, input.Now, nil)
			if err := engine.Readiness().SetReady(ctx); err != nil {
				t.Fatal(err)
			}
			lease, archive := testPolicyArchive(t)
			t.Cleanup(func() { _ = archive.Close() })
			t.Cleanup(func() { _ = lease.Close() })
			handler, err := NewPolicyMachineHandler(engine, archive)
			if err != nil {
				t.Fatal(err)
			}
			server := NewServer("secret", database, log.New(io.Discard, "", 0))
			server.MachineClientID = "machine"
			server.machineClients = database
			server.Human = &HumanAPI{}
			if err := server.AttachPolicy(&PolicyAPIConfig{Engine: engine, Handler: handler, Archive: archive, Lease: lease, DurableAudit: audit}); err != nil {
				t.Fatal(err)
			}
			body := &hookBodyReader{
				reader: bytes.NewReader(input.CanonicalRequest),
				hook:   func() { tc.hook(t, database, input.Now) },
			}
			req := httptest.NewRequest(http.MethodPost, "/v2/policy/base-manifests", body)
			req.Header.Set("Authorization", "Bearer secret")
			w := httptest.NewRecorder()
			server.ServeHTTP(w, req)
			if tc.wantStatus == http.StatusUnauthorized {
				requirePlain401(t, w)
			} else if w.Code != tc.wantStatus {
				t.Fatalf("status = %d %s; want %d", w.Code, w.Body, tc.wantStatus)
			}
			if name == "database unavailable while reading body" {
				execSQL(t, database, `ALTER TABLE gone RENAME TO machine_clients`)
			}
			_, err = policies.Fetch(ctx, input.Key)
			if tc.wantAdmit && err != nil {
				t.Fatalf("Fetch after valid POST: %v", err)
			}
			if !tc.wantAdmit && !errors.Is(err, policystore.ErrNotFound) {
				t.Fatalf("Fetch after refused POST: %v; want ErrNotFound", err)
			}
		})
	}
}
