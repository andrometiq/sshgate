package hosted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	"github.com/karthikeyan5/sshgate/pkg/signerkit/sqlitestore"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/keyset"
)

// hostedKeys is a key directory and a signing core that was started on it.
type hostedKeys struct {
	path  string
	files signerkit.KeyFiles
	core  *signerkit.Service
}

func newHostedKeys(t *testing.T) *hostedKeys {
	t.Helper()
	k := &hostedKeys{path: filepath.Join(t.TempDir(), "gate.key")}
	if err := signerkit.GenerateKeyPair(k.path, k.path+".pub"); err != nil {
		t.Fatal(err)
	}
	k.rotate(t, signerkit.RotateKeyNew)
	k.core = k.start(t, k.path)
	return k
}

func (k *hostedKeys) rotate(t *testing.T, action signerkit.RotateKeyAction) {
	t.Helper()
	result, err := signerkit.RotateKeyFiles(k.path, k.path+".pub", action)
	if err != nil {
		t.Fatal(err)
	}
	k.files = result.KeyFiles
}

func (k *hostedKeys) start(t *testing.T, rotationPath string) *signerkit.Service {
	t.Helper()
	key, err := signerkit.LoadKey(k.path)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard), SigningKeyPath: rotationPath})
	if err != nil {
		t.Fatal(err)
	}
	return core
}

// draft adds the second key to one host.
func (k *hostedKeys) draft(now time.Time) ap.ApprovalDraft {
	change := ap.KeysetChange{From: []ed25519.PublicKey{k.files.Active}, To: []ed25519.PublicKey{k.files.Active, k.files.Other}}
	draft := hostedStepDraft(adminStep(change.String()), true)
	draft.Coordinator, draft.CommandJob.StopPolicy, draft.CommandJob.MaxOutputBytes = ap.CoordinatorInProcessSync, ap.StopNever, 0
	draft.SubmitNotAfter = now.Add(ap.ValidityMin)
	return draft
}

// startedServer runs core as the server command does.
func startedServer(t *testing.T, core *signerkit.Service) (*Server, *sqlitestore.DB) {
	t.Helper()
	_, db, _ := approvalEngineFixture(t, false)
	s := NewServer("secret", db, log.New(io.Discard, "", 0))
	s.MachineClientID = "client"
	c := OrdinaryConfig{Validity: 6 * time.Hour, Retention: 48 * time.Hour, ReportHorizon: time.Hour, LegacyTTL: time.Hour, AssistTimeout: time.Second, MaxFullRows: 8, MaxRows: 20}
	if err := s.StartApprovals(db, core, signerkit.NewAppendOnlySink(io.Discard), c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, db
}

const signingKeysURL = aw.HostedRoot + "/signing-keys"

type serverTransport struct{ s *Server }

func (h serverTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	h.s.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestHostedSigningKeys(t *testing.T) {
	t.Parallel()
	k := newHostedKeys(t)
	s, _ := startedServer(t, k.core)
	raw, err := os.ReadFile(k.path)
	if err != nil {
		t.Fatal(err)
	}
	next, err := os.ReadFile(k.path + ".next")
	if err != nil {
		t.Fatal(err)
	}
	clean := func(body []byte) {
		t.Helper()
		for _, secret := range []string{filepath.Dir(k.path), string(raw[:8]), hex.EncodeToString(raw[:8]), base64.StdEncoding.EncodeToString(raw[:9]), string(next[:8]), hex.EncodeToString(next[:8]), base64.StdEncoding.EncodeToString(next[:9])} {
			if bytes.Contains(body, []byte(secret)) {
				t.Errorf("the path or a private byte is in %s", body)
			}
		}
	}
	ask := func(s *Server, want aw.SigningKeys) {
		t.Helper()
		for _, query := range []string{"", "?requester_sub=local-uid%3A1000"} {
			w := approvalHTTPRequest(s, "GET", signingKeysURL+query, nil)
			if got := approvalHTTPResponse(t, aw.KindSigningKeys, w); *got.SigningKeys != want {
				t.Errorf("signing keys %+v, want %+v", *got.SigningKeys, want)
			}
			clean(w.Body.Bytes())
		}
	}
	text := base64.StdEncoding.EncodeToString
	want := aw.SigningKeys{Active: text(k.files.Active), Other: text(k.files.Other), OtherSlot: "next", OtherPrivate: true}
	ask(s, want)

	// The whole way: a local daemon in front of this server.
	forwarder := &signerkit.HostedServerBackend{BaseURL: "https://signer.example", APIKey: "secret", ClientID: "client", HTTPClient: &http.Client{Transport: serverTransport{s}}}
	runtime, err := signerkit.NewApprovalRuntime(signerkit.ApprovalRuntimeConfig{Forwarder: forwarder})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	auditLog, err := signerkit.OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()
	own, err := signerkit.LoadKey(newHostedKeys(t).path)
	if err != nil {
		t.Fatal(err)
	}
	local, err := signerkit.New(signerkit.Config{Signer: own, Backend: forwarder, Audit: auditLog})
	if err != nil {
		t.Fatal(err)
	}
	if err := local.AttachApprovals(runtime); err != nil {
		t.Fatal(err)
	}
	request, err := aw.MarshalLocalRequest(aw.SigningKeysRequest{ApprovalProto: 1, Kind: aw.KindSigningKeys})
	if err != nil {
		t.Fatal(err)
	}
	var answer bytes.Buffer
	conn := struct {
		io.Reader
		io.Writer
	}{bytes.NewReader(request), &answer}
	if err := local.HandleSignRequestWithPeer(context.Background(), conn, &signerkit.PeerCredentials{UID: 1000}); err != nil {
		t.Fatal(err)
	}
	if got, err := aw.DecodeLocalResponse(aw.KindSigningKeys, answer.Bytes()); err != nil || *got.SigningKeys != want {
		t.Errorf("through the daemon: %s, %v", answer.Bytes(), err)
	}

	for _, auth := range []string{"", "Bearer wrong", "Bearer "} {
		r := httptest.NewRequest("GET", signingKeysURL, nil)
		r.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || bytes.Contains(w.Body.Bytes(), []byte("active")) {
			t.Errorf("bearer %q: %d %s", auth, w.Code, w.Body)
		}
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "HEAD"} {
		if w := approvalHTTPRequest(s, method, signingKeysURL, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d %s", method, w.Code, w.Body)
		}
	}
	approvalHTTPError(t, approvalHTTPRequest(s, "GET", signingKeysURL+"/x", nil), ap.CodeNotFound)
	for _, query := range []string{"?x=1", "?requester_sub=root", "?limit=5"} {
		approvalHTTPError(t, approvalHTTPRequest(s, "GET", signingKeysURL+query, nil), ap.CodeInvalidRequest)
	}

	// A server that signs nothing now still answers.
	if err := k.core.Lock("incident", signerkit.Operator{ID: "op"}); err != nil {
		t.Fatal(err)
	}
	ask(s, want)
	k.rotate(t, signerkit.RotateKeyUseNext)
	ask(s, aw.SigningKeys{Active: want.Active, Restart: true})
	if err := os.Chmod(k.path, 0o644); err != nil {
		t.Fatal(err)
	}
	ask(s, aw.SigningKeys{Active: want.Active, Unusable: true})
	if err := os.Chmod(k.path, 0o600); err != nil {
		t.Fatal(err)
	}

	// Without key files, or attached by an embedder, rotation is off.
	off, _ := startedServer(t, k.start(t, ""))
	embedded, _, _ := approvalHTTPFixture(t)
	for _, s := range []*Server{off, embedded} {
		w := approvalHTTPRequest(s, "GET", signingKeysURL, nil)
		approvalHTTPError(t, w, ap.CodeInvalidRequest)
		clean(w.Body.Bytes())
	}
}

// TestHostedKeysetRefusedBeforeAHuman: a job that this server would not sign
// leaves no row, so nobody is asked about it.
func TestHostedKeysetRefusedBeforeAHuman(t *testing.T) {
	t.Parallel()
	k := newHostedKeys(t)
	submit := func(s *Server, draft ap.ApprovalDraft) *httptest.ResponseRecorder {
		return approvalHTTPRequest(s, "POST", aw.HostedRoot, approvalHTTPBody(t, aw.HostedSubmitBody{ApprovalProto: 1, Draft: draft}))
	}
	refused := func(name string, s *Server, db *sqlitestore.DB) {
		t.Helper()
		if w := submit(s, k.draft(time.Now().UTC())); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		} else {
			approvalHTTPError(t, w, ap.CodeInvalidRequest)
		}
		if row, err := db.ReadV2(context.Background(), approvalKey(1)); err == nil {
			t.Errorf("%s: a refused job left the row %+v", name, row.Record.Header)
		}
	}
	off, offDB := startedServer(t, k.start(t, ""))
	refused("rotation off", off, offDB)

	s, db := startedServer(t, k.core)
	good := k.files
	k.files.Other = make(ed25519.PublicKey, ed25519.PublicKeySize)
	k.files.Other[0] = 7
	refused("foreign key", s, db)
	k.files = good
	k.rotate(t, signerkit.RotateKeyUseNext)
	k.files = good
	refused("restart pending", s, db)
	k.rotate(t, signerkit.RotateKeyUseOld)
	k.files = good
	approvalHTTPResponse(t, aw.KindSubmit, submit(s, k.draft(time.Now().UTC())))
	readApproval(t, db, 1)
}

// keysetFixture votes and claims on a fake clock, with the freezer and the
// minter of the server command.
func keysetFixture(t *testing.T, k *hostedKeys, required int) *slcHostedFixture {
	t.Helper()
	f := newSLCHostedFixture(t, false)
	f.e.config.Freezer = ordinaryFreezer{6 * time.Hour, k.core.CheckKeysetJob}
	f.e.config.Minter = ApprovalV2Minter{Core: k.core}
	f.e.config.RequiredApprovals = required
	return f
}

func requireGateLine(t *testing.T, f *slcHostedFixture, k *hostedKeys, claim *aw.ClaimAnswer) {
	t.Helper()
	if claim == nil || claim.Status != ap.ClaimSignatures || len(claim.Signatures) != 1 {
		t.Fatalf("claim = %+v", claim)
	}
	update, err := keyset.ParseUpdateLine(claim.Signatures[0])
	if err != nil {
		t.Fatal(err)
	}
	current, err := keyset.FromLegacyPubKey(k.files.Active)
	if err != nil {
		t.Fatal(err)
	}
	target := k.draft(f.clock.Wall()).CommandJob.Steps[0].Target
	next, err := keyset.VerifyUpdate(current, update, f.clock.Wall(), []string{target.TrustedHostFingerprint}, target.ResolvedUser)
	if err != nil || next.Seq != 1 || len(next.Keys) != 2 || !next.Keys[0].Pub.Equal(k.files.Active) || !next.Keys[1].Pub.Equal(k.files.Other) {
		t.Fatalf("the gate gets %+v, %v", next, err)
	}
}

func TestHostedKeysetApprovalMintsGateLine(t *testing.T) {
	t.Parallel()
	k := newHostedKeys(t)
	f := keysetFixture(t, k, 1)
	claim := f.approveAndClaim(t, k.draft(f.clock.Wall()), func() { f.clock.Advance(10 * time.Second) })
	requireGateLine(t, f, k, claim)
}

func TestHostedKeysetNeedsQuorum(t *testing.T) {
	t.Parallel()
	k := newHostedKeys(t)
	f := keysetFixture(t, k, 2)
	if _, err := f.e.Submit(context.Background(), "client", "", k.draft(f.clock.Wall())); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.e.mutate(context.Background(), approvalKey(1), ap.AssistDone{Unavailable: "test"}, ap.Inputs{}); err != nil {
		t.Fatal(err)
	}
	session := &f.s.Human.Auth.store.(*voteSessionStore).session
	handle := readApproval(t, f.db, 1).RecordHandle
	// The first person votes twice, which is still one vote.
	for vote, user := range []string{"operator", "operator", "other"} {
		session.UserID = user
		w := f.voteWithCap(t, handle, "approve", 0)
		if (w.Code == 200) != (vote != 1) {
			t.Fatalf("vote %d: %d %s", vote, w.Code, w.Body)
		}
		f.flushRecord(t, 1)
		claim := approvalHTTPResponse(t, aw.KindClaim, f.claimHTTP(t, 1)).Claim
		if user == "other" {
			requireGateLine(t, f, k, claim)
		} else if claim.Status != ap.ClaimNotReady || len(claim.Signatures) != 0 {
			t.Fatalf("after vote %d: claim = %+v", vote, claim)
		}
	}
}
