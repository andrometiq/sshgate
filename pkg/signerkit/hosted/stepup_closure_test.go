package hosted

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/store"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
)

// ORCH-L-9: every state-changing route this package registers is tabled with
// what authenticates it. Only /auth/logout and /auth/webauthn/register/finish
// change state on a session alone, and every route the table gives a
// session-class step-up refuses a code-less POST with 401 and changes nothing.

type routeGuard string

const (
	guardMachine   routeGuard = "machine"                       // the bearer key
	guardSignIn    routeGuard = "signin"                        // a signin-class code; makes a session
	guardPasskey   routeGuard = "passkey sign-in"               // a passkey assertion; makes a session
	guardStepUp    routeGuard = "session step-up"               // a session and a session-class code
	guardChallenge routeGuard = "session challenge (read-only)" // a session only; writes zero DB state
	guardSession   routeGuard = "session alone"
)

var mutationRouteGuards = map[string]routeGuard{
	"POST /v1/sign":                                guardMachine,
	"POST /mcp":                                    guardMachine,
	"POST /auth/login":                             guardSignIn,
	"POST /auth/totp/verify":                       guardSignIn,
	"POST /auth/webauthn/login/begin":              guardPasskey,
	"POST /auth/webauthn/login/finish":             guardPasskey,
	"POST /auth/totp/enroll":                       guardStepUp,
	"POST /auth/webauthn/register/begin":           guardStepUp,
	"POST /auth/webauthn/register/finish":          guardSession,
	"POST /auth/webauthn/stepup/begin":             guardChallenge,
	"POST /auth/webauthn/credentials/{id}/delete":  guardStepUp,
	"POST /auth/logout":                            guardSession,
	"POST /ui/request/{id}/approve":                guardStepUp,
	"POST /ui/request/{id}/deny":                   guardStepUp,
	"POST /ui/request/{id}/cancel":                 guardStepUp,
	"POST /ui/v2/request/{handle}/approve":         guardStepUp,
	"POST /ui/v2/request/{handle}/deny":            guardStepUp,
	"POST /ui/v2/request/{handle}/cancel":          guardStepUp,
	"POST /ui/v2/request/{handle}/revoke":          guardStepUp,
	"POST /ui/clients/{id}/revoke":                 guardStepUp,
	"POST /ui/servers/{name}/remove":               guardStepUp,
	"POST /ui/v2/deny-all/snapshot":                guardChallenge,
	"POST /ui/v2/deny-all/confirm":                 guardStepUp,
	"POST /ui/policy/requests/{review_id}/approve": guardStepUp,
	"POST /ui/policy/requests/{review_id}/deny":    guardStepUp,
}

// registeredMutationRoutes lists every pattern other than GET or HEAD passed
// to Handle or HandleFunc in the package's non-test sources. A Go overlay
// changes what is compiled, not what a test reads, so a mutation run names
// its overlay in SSHGATE_TEST_SOURCE_OVERLAY.
func registeredMutationRoutes(t *testing.T) []string {
	t.Helper()
	var overlay struct{ Replace map[string]string }
	if path := os.Getenv("SSHGATE_TEST_SOURCE_OVERLAY"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &overlay); err != nil {
			t.Fatal(err)
		}
	}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var out []string
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		path, err := filepath.Abs(name)
		if err != nil {
			t.Fatal(err)
		}
		if replacement, ok := overlay.Replace[path]; ok {
			path = replacement
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Handle" && selector.Sel.Name != "HandleFunc" {
				return true
			}
			literal, ok := call.Args[0].(*ast.BasicLit)
			if !ok || literal.Kind != token.STRING {
				t.Fatalf("%s: a route pattern that is not a string literal", fset.Position(call.Pos()))
			}
			pattern, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(pattern, "GET ") && !strings.HasPrefix(pattern, "HEAD ") {
				out = append(out, pattern)
			}
			return true
		})
	}
	return out
}

// dbSnapshot renders every row of every table, so a probe can show that it
// changed nothing.
func dbSnapshot(t *testing.T, db *sqlitestore.DB) string {
	t.Helper()
	tx, err := db.BeginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	var out strings.Builder
	for _, table := range tables {
		rows, err := tx.Query(`SELECT * FROM "` + table + `" ORDER BY rowid`)
		if err != nil {
			rows, err = tx.Query(`SELECT * FROM "` + table + `"`)
		}
		if err != nil {
			t.Fatal(err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for i := range values {
				pointers[i] = &values[i]
			}
			if err := rows.Scan(pointers...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%s %q\n", table, fmt.Sprint(values...))
		}
		rows.Close()
	}
	return out.String()
}

func TestHumanMutationRoutesAllTakeStepUp(t *testing.T) {
	t.Parallel()
	registered := registeredMutationRoutes(t)
	for _, pattern := range registered {
		if _, ok := mutationRouteGuards[pattern]; !ok {
			t.Logf("untabled route %q", pattern)
			t.Fatal("MUTATION-EFFECT stepup-route-unlisted")
		}
	}
	var sessionAlone []string
	for pattern, guard := range mutationRouteGuards {
		if !slices.Contains(registered, pattern) {
			t.Errorf("tabled route %q is not registered", pattern)
		}
		if guard == guardSession {
			sessionAlone = append(sessionAlone, pattern)
		}
	}
	slices.Sort(sessionAlone)
	if want := []string{"POST /auth/logout", "POST /auth/webauthn/register/finish"}; !slices.Equal(sessionAlone, want) {
		t.Fatalf("routes changing state on a session alone = %q, want %q", sessionAlone, want)
	}

	h := newCancelStepUpHarness(t, filepath.Join(t.TempDir(), "closure.db"), lockoutStart())
	h.admin()
	h.user("id-op", "op")
	h.attachClients()
	h.lists().setList(t, false, "web-1") // while names are checked, v1 votes stop before the code
	operator, admin := h.session("id-op"), h.session("root")
	// Register a real passkey for operator so stepup/begin returns 200 and
	// credentials/{id}/delete reaches its step-up gate on a real credential.
	opCredID := seedPasskeyForClosure(t, h, "id-op", operator)
	// A v2 record whose assist is settled, so its challenge allows approve too.
	n := h.submitV2()
	if _, _, err := h.e.mutate(context.Background(), approvalKey(n), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	record := readApproval(t, h.db, n)
	// A second v2 record that is approved and live so revoke reaches its step-up gate.
	nLive := h.submitV2()
	if _, _, err := h.e.mutate(context.Background(), approvalKey(nLive), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	liveRow := readApproval(t, h.db, nLive)
	if _, err := h.e.Vote(context.Background(), approvalKey(nLive), ap.CastVote{
		Operator: "operator", Decision: ap.VoteApprove, Authn: "webauthn",
		Hosted: &ap.HostedTap{PlanHash: liveRow.Record.Header.PlanHash, Revision: 1, Digest: liveRow.Record.Header.Assist.Digest, Actions: ap.ActionsAt(1)},
	}); err != nil {
		t.Fatal(err)
	}
	liveRecord := readApproval(t, h.db, nLive)
	legacy := h.legacyRow(store.StatusPending, h.now.Add(time.Hour))
	challenge := func(path string) string {
		w := h.do("GET", path, operator, nil)
		var body struct {
			VoteChallenge struct {
				Challenge string `json:"challenge"`
			} `json:"vote_challenge"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || body.VoteChallenge.Challenge == "" {
			t.Fatalf("challenge from %s: %d %s", path, w.Code, w.Body)
		}
		return body.VoteChallenge.Challenge
	}
	post := func(session, path string, body any) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder { return h.do("POST", path, session, body) }
	}
	// Challenge-only POST routes must return 200 without mutating the database.
	challengeProbes := map[string]func() *httptest.ResponseRecorder{
		"POST /auth/webauthn/stepup/begin": post(operator, "/auth/webauthn/stepup/begin", map[string]string{}),
		"POST /ui/v2/deny-all/snapshot":    post(admin, "/ui/v2/deny-all/snapshot", map[string]string{}),
	}
	var denyAllSnap struct {
		SnapshotID string `json:"snapshot_id"`
		Challenge  string `json:"challenge"`
	}
	for pattern, guard := range mutationRouteGuards {
		if guard != guardChallenge {
			continue
		}
		probe, ok := challengeProbes[pattern]
		if !ok {
			t.Errorf("no probe for challenge route %q", pattern)
			continue
		}
		before := dbSnapshot(t, h.db)
		w := probe()
		if w.Code != 200 {
			t.Errorf("%s = %d %s, want 200", pattern, w.Code, w.Body)
		}
		if dbSnapshot(t, h.db) != before {
			t.Errorf("%s mutated the database", pattern)
		}
		if pattern == "POST /ui/v2/deny-all/snapshot" {
			if err := json.Unmarshal(w.Body.Bytes(), &denyAllSnap); err != nil || denyAllSnap.SnapshotID == "" || denyAllSnap.Challenge == "" {
				t.Fatalf("deny-all snapshot response: %d %s", w.Code, w.Body)
			}
		}
	}
	// A code-less vote spends nothing, so one challenge per plane serves both
	// decisions; fetching them first keeps every probe's snapshot exact.
	v1Path, v2Path := "/ui/request/"+legacy, "/ui/v2/request/"+record.RecordHandle
	v1Vote, v2Vote := map[string]string{"challenge": challenge(v1Path)}, map[string]string{"challenge": challenge(v2Path)}
	probes := map[string]func() *httptest.ResponseRecorder{
		"POST /auth/totp/enroll":                      post(operator, "/auth/totp/enroll", map[string]string{"current_totp": ""}),
		"POST /auth/webauthn/register/begin":          post(operator, "/auth/webauthn/register/begin", map[string]string{"current_totp": ""}),
		"POST /auth/webauthn/credentials/{id}/delete": post(operator, fmt.Sprintf("/auth/webauthn/credentials/%d/delete", opCredID), map[string]string{}),
		"POST /ui/request/{id}/approve":               post(operator, v1Path+"/approve", v1Vote),
		"POST /ui/request/{id}/deny":                  post(operator, v1Path+"/deny", v1Vote),
		"POST /ui/request/{id}/cancel":                post(admin, v1Path+"/cancel", map[string]string{}),
		"POST /ui/v2/request/{handle}/approve":        post(operator, v2Path+"/approve", v2Vote),
		"POST /ui/v2/request/{handle}/deny":           post(operator, v2Path+"/deny", v2Vote),
		"POST /ui/v2/request/{handle}/cancel":         post(admin, v2Path+"/cancel", map[string]string{"plan_hash": record.Record.Header.PlanHash}),
		"POST /ui/v2/request/{handle}/revoke":         post(operator, "/ui/v2/request/"+liveRecord.RecordHandle+"/revoke", map[string]string{}),
		"POST /ui/clients/{id}/revoke":                post(operator, "/ui/clients/laptop/revoke", map[string]string{}),
		"POST /ui/servers/{name}/remove":              post(operator, "/ui/servers/web-1/remove", map[string]any{"revision": 1}),
		"POST /ui/v2/deny-all/confirm":                post(admin, "/ui/v2/deny-all/confirm", map[string]string{"snapshot_id": denyAllSnap.SnapshotID, "challenge": denyAllSnap.Challenge}),
	}
	for _, decision := range []string{"approve", "deny"} {
		probes["POST /ui/policy/requests/{review_id}/"+decision] = func() *httptest.ResponseRecorder {
			handler, policy, row, _ := newPolicyHumanHandlerFixture(t)
			row.VoteStepUpRequired = true
			handler.human = h.srv.Human
			state := func() string {
				return fmt.Sprintf("%d/%d/%s/%d", len(policy.prepared), len(policy.votes[row.Key()]), row.State, row.StateVersion)
			}
			before := state()
			w := httptest.NewRecorder()
			handler.ServeAuthenticated(w, h.request("POST", "/ui/policy/requests/"+row.ReviewID+"/"+decision, "", map[string]string{}), "id-op")
			if state() != before {
				t.Errorf("a code-less policy %s changed the request", decision)
			}
			return w
		}
	}
	for pattern, guard := range mutationRouteGuards {
		if guard != guardStepUp {
			continue
		}
		probe, ok := probes[pattern]
		if !ok {
			t.Errorf("no probe for step-up route %q", pattern)
			continue
		}
		before := dbSnapshot(t, h.db)
		w := probe()
		if w.Code != 401 || !strings.HasSuffix(w.Body.String(), `step-up required"}`+"\n") {
			t.Errorf("%s without a code = %d %s", pattern, w.Code, w.Body)
		}
		if dbSnapshot(t, h.db) != before {
			t.Errorf("%s without a code changed the database", pattern)
		}
	}
}

func seedPasskeyForClosure(t *testing.T, h *cancelStepUpHarness, userID, sessionID string) int64 {
	t.Helper()
	ctx := context.Background()
	rp := virtualwebauthn.RelyingParty{ID: lockoutRPID, Name: "SSHGate", Origin: lockoutOrigin}
	options, chalID, err := h.srv.Human.Auth.BeginRegistration(ctx, userID, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(options)
	att, err := virtualwebauthn.ParseAttestationOptions(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	auth := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	row, err := h.srv.Human.Auth.FinishRegistration(ctx, userID, sessionID, chalID, []byte(virtualwebauthn.CreateAttestationResponse(rp, auth, cred, *att)))
	if err != nil {
		t.Fatal(err)
	}
	return row.ID
}
