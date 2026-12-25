package hosted

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

const readLeaseTarget = aw.HostedRoot + "/read-lease"

type leaseFixture struct {
	machineFixture
	leases *signerkit.ReadLeases
	audit  *listAudit
	holder ed25519.PrivateKey
}

// newLeaseFixture is a signer with web-1 on its list and the name checks off.
func newLeaseFixture(t *testing.T) leaseFixture {
	t.Helper()
	f := leaseFixture{machineFixture: newListFixture(t), audit: &listAudit{}}
	f.setList(t, false, "web-1")
	f.e.config.AuditSink = f.audit
	var err error
	if f.leases, err = signerkit.OpenReadLeases(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	_, f.holder, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	core, err := signerkit.New(signerkit.Config{Signer: f.holder, Audit: f.audit, ReadLeases: f.leases})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	f.s.readLease = core.ReadLease
	return f
}

func (f leaseFixture) body(t *testing.T, server string) []byte {
	t.Helper()
	entry := listEntry(server)
	return approvalHTTPBody(t, aw.HostedReadLeaseBody{ApprovalProto: 1, Account: entry.Account, Fingerprint: entry.Fingerprints[0], Pub: hex.EncodeToString(f.holder.Public().(ed25519.PublicKey))})
}

// lease is what the gate of web-1 reads in the lease that key gets.
func (f leaseFixture) lease(t *testing.T, key string) sigwire.Lease {
	t.Helper()
	answer := approvalHTTPResponse(t, aw.KindReadLease, f.do(key, "POST", readLeaseTarget, f.body(t, "web-1"))).ReadLease
	if answer == nil {
		t.Fatal("no lease")
	}
	public, err := hex.DecodeString(answer.Key)
	if err != nil {
		t.Fatal(err)
	}
	line, err := sigwire.BindLease(answer.Lease, f.holder, "uptime")
	if err != nil {
		t.Fatal(err)
	}
	entry := listEntry("web-1")
	bound, command := sigwire.CutLease(line)
	lease, err := sigwire.VerifyLease(bound, command, []ed25519.PublicKey{public}, entry.Fingerprints, entry.Account, f.clock.Wall())
	if err != nil {
		t.Fatal(err)
	}
	return lease
}

func (f leaseFixture) wantRows(t *testing.T, want int, parts ...string) {
	t.Helper()
	if rows := f.audit.having(append(parts, aw.KindReadLease)...); len(rows) != want {
		mutationEffect(t, "read-lease-audit", "%d rows with %q, want %d: %q", len(rows), parts, want, f.audit.rows)
	}
}

func TestHostedReadLease(t *testing.T) {
	t.Parallel()
	f := newLeaseFixture(t)
	now := f.clock.Wall().Unix()
	if lease := f.lease(t, laptopKey); lease.By != "laptop" || lease.IssuedAt != now || lease.Exp != now+900 || lease.Cut != 0 {
		t.Fatalf("%+v", lease)
	}
	f.lease(t, laptopKey)
	f.wantRows(t, 1, "read_started{web-1}", "laptop")
	f.lease(t, clientKey)
	f.wantRows(t, 2, "read_started{web-1}")

	// None of these is not_found: to the client, that is an older server.
	refused := func(server, refusal string) {
		t.Helper()
		w := f.do(laptopKey, "POST", readLeaseTarget, f.body(t, server))
		answer, _ := aw.ClassifyHostedResponse(aw.KindReadLease, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
		if answer.Error == nil || answer.Error.Code != ap.CodeInvalidRequest {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if got, _ := ap.ParseRefusal(answer.Error.Message); got != refusal {
			t.Fatalf("refused with %q, want %q", answer.Error.Message, refusal)
		}
		if refusal != "" {
			f.wantRows(t, 1, "refused{"+refusal+"}", "laptop")
		}
	}
	refused("web-2", ap.RefusalNotEnrolled)
	if err := f.leases.Stop(); err != nil {
		t.Fatal(err)
	}
	refused("web-1", ap.RefusalReadsStopped)
	f.exec(t, breakList)
	refused("web-1", ap.RefusalListUnusable)
	f.s.readLease = machineTestCore(t).ReadLease // a core without a lease key
	f.exec(t, repairList)
	refused("web-1", "")
	f.s.readLease = nil
	refused("web-1", "")
}

// The server that a start makes asks the core.
func TestStartedServerHandsOutReadLeases(t *testing.T) {
	t.Parallel()
	f := newLeaseFixture(t)
	core, err := signerkit.New(signerkit.Config{Signer: f.holder, Audit: f.audit, ReadLeases: f.leases})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { core.Close() })
	f.s, _ = startedServer(t, core)
	w := f.do("secret", "POST", readLeaseTarget, f.body(t, "web-1"))
	answer, _ := aw.ClassifyHostedResponse(aw.KindReadLease, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
	if answer.Error == nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got, _ := ap.ParseRefusal(answer.Error.Message); got != ap.RefusalNotEnrolled { // its list is empty
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// A revoke cuts off its machine at once, and the others' next leases carry it.
func TestHostedReadLeaseAfterARevoke(t *testing.T) {
	t.Parallel()
	f := newLeaseFixture(t)
	f.add(t, "stolen", "key-stolen", "other")
	before := f.lease(t, "key-stolen")

	// Revoked while its request arrives.
	r := httptest.NewRequest("POST", readLeaseTarget, &lateBody{Reader: bytes.NewReader(f.body(t, "web-1")), arrives: func() { f.revoke(t, "stolen") }})
	r.Header.Set("Authorization", "Bearer key-stolen")
	w := httptest.NewRecorder()
	f.s.ServeHTTP(w, r)
	if w.Code != 401 {
		mutationEffect(t, "revoked-machine-reads", "%d %s", w.Code, w.Body)
	}
	requirePlain401(t, f.do("key-stolen", "POST", readLeaseTarget, f.body(t, "web-1")))

	// In the same second already: newer than the cut, which is not older than the
	// revoked machine's last lease.
	revoked := f.clock.Wall().Unix()
	after := f.lease(t, laptopKey)
	if after.Cut != revoked || after.IssuedAt <= after.Cut || before.IssuedAt > after.Cut {
		mutationEffect(t, "read-lease-cut", "before %+v, after %+v, revoked at %d", before, after, revoked)
	}
	f.clock.Advance(time.Hour)
	if later := f.lease(t, laptopKey); later.Cut != revoked || later.IssuedAt != f.clock.Wall().Unix() {
		t.Fatalf("%+v", later)
	}

	// Two revokes, one of them from before the clock was set back.
	f.exec(t, fmt.Sprintf(`UPDATE machine_clients SET revoked_at = %d, revoked_by = 'root' WHERE id = 'client'`, f.clock.Wall().Unix()+3600))
	if lease := f.lease(t, laptopKey); lease.Cut != revoked {
		mutationEffect(t, "read-lease-cut", "a cut in the future: %+v", lease)
	}
}

// The daemon that forwards a revoked machine's request must not say that the
// signer is down.
func TestRevokedMachineBehindAForwarder(t *testing.T) {
	t.Parallel()
	f := newLeaseFixture(t)
	server := httptest.NewServer(f.s)
	defer server.Close()
	audit, err := signerkit.OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	forwarder := &signerkit.HostedServerBackend{BaseURL: server.URL, APIKey: laptopKey, ClientID: "laptop", HTTPClient: &http.Client{}}
	service, err := signerkit.New(signerkit.Config{Signer: f.holder, Backend: forwarder, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	runtime, err := signerkit.NewApprovalRuntime(signerkit.ApprovalRuntimeConfig{Forwarder: forwarder})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if err := service.AttachApprovals(runtime); err != nil {
		t.Fatal(err)
	}
	entry := listEntry("web-1")
	frame, err := json.Marshal(aw.ReadLeaseRequest{ApprovalProto: 1, Kind: aw.KindReadLease, Account: entry.Account, Fingerprint: entry.Fingerprints[0], Pub: hex.EncodeToString(f.holder.Public().(ed25519.PublicKey))})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(kind string, frame []byte) aw.Response {
		t.Helper()
		var out bytes.Buffer
		conn := struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(append(frame, '\n')), &out}
		if err := service.HandleSignRequestWithPeer(context.Background(), conn, &signerkit.PeerCredentials{UID: 1000}); err != nil {
			t.Fatal(err)
		}
		answer, _ := aw.DecodeLocalResponse(kind, out.Bytes())
		return answer
	}
	if answer := ask(aw.KindReadLease, frame); answer.ReadLease == nil {
		t.Fatalf("%+v", answer.Error)
	}
	f.revoke(t, "laptop")
	if answer := ask(aw.KindReadLease, frame); answer.Error == nil || answer.Error.Code != ap.CodeNotFound {
		mutationEffect(t, "revoked-machine-reads", "%+v", answer)
	}
	// For the others, not_found would say that the request is unknown.
	keys, err := json.Marshal(aw.SigningKeysRequest{ApprovalProto: 1, Kind: aw.KindSigningKeys})
	if err != nil {
		t.Fatal(err)
	}
	if answer := ask(aw.KindSigningKeys, keys); answer.Error == nil || answer.Error.Code != ap.CodeLifecycleUnavailable {
		mutationEffect(t, "refused-key-looks-unknown", "%+v", answer)
	}
}
