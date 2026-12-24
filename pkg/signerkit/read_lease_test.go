package signerkit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

var leaseHolder = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

func leaseFor(server ap.ServerEntry) aw.ReadLeaseRequest {
	return aw.ReadLeaseRequest{ApprovalProto: 1, Kind: aw.KindReadLease, Account: server.Account, Fingerprint: server.Fingerprints[0], Pub: hex.EncodeToString(publicHalf(leaseHolder))}
}

// lease asks for a lease and returns it as a gate with the signer's key reads it.
func (h *listHarness) lease(server ap.ServerEntry) sigwire.Lease {
	h.t.Helper()
	answer := approvalResponse(h.t, aw.KindReadLease, []byte(h.answered(leaseFor(server))), "").ReadLease
	key, err := hex.DecodeString(answer.Key)
	h.must(err)
	line, err := sigwire.BindLease(answer.Lease, leaseHolder, "uptime")
	h.must(err)
	bound, command := sigwire.CutLease(line)
	lease, err := sigwire.VerifyLease(bound, command, []ed25519.PublicKey{key}, server.Fingerprints, server.Account, h.clock.Wall())
	h.must(err)
	return lease
}

func (h *listHarness) wantRows(prefix string, want ...string) {
	h.t.Helper()
	var got []string
	for _, row := range h.audits(prefix) {
		if row.Approval.Kind == aw.KindReadLease {
			got = append(got, row.Approval.Principal+" "+row.Approval.Transition)
		}
	}
	if !slices.Equal(got, want) {
		h.t.Fatalf("MUTATION-EFFECT read-lease-audit\nrows %q, want %q", got, want)
	}
}

func TestReadLeaseIsAudited(t *testing.T) {
	t.Parallel()
	// The name checks are off: a listed server gets its leases all the same.
	withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
		first := h.lease(webServer)
		at := h.clock.Wall().Unix()
		if first.By != "local-uid:1000" || first.IssuedAt != at || first.Exp != at+900 || first.Cut != 0 {
			t.Fatalf("%+v", first)
		}
		started := []string{"local-uid:1000 read_started{web-1}"}
		h.wantRows("read_started", started...)
		h.clock.Advance(14 * time.Minute)
		h.lease(webServer)
		h.clock.Advance(14 * time.Minute)
		h.lease(webServer)
		h.wantRows("read_started", started...)
		h.lease(dbServer)
		started = append(started, "local-uid:1000 read_started{db-1}")
		h.wantRows("read_started", started...)
		if got := h.leases.Reading(h.clock.Wall()); !slices.Equal(got, []string{"db-1", "web-1"}) {
			t.Fatalf("reading %q", got)
		}
		h.clock.Advance(15 * time.Minute)
		if got := h.leases.Reading(h.clock.Wall()); got != nil {
			t.Fatalf("still reading %q", got)
		}
		h.lease(webServer)
		h.wantRows("read_started", append(started, started[0])...)
		h.wantRows("refused")
	})
}

// Each rule refuses alone, and leaves one audit row.
func TestReadLeaseRefusals(t *testing.T) {
	t.Parallel()
	otherAccount, otherKey := leaseFor(webServer), leaseFor(webServer)
	otherAccount.Account, otherKey.Fingerprint = "root", legacyFingerprint("other")
	for name, c := range map[string]struct {
		request aw.ReadLeaseRequest
		setUp   func(*listHarness)
		code    ap.Code
		refusal string
	}{
		"account not listed":  {otherAccount, nil, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"host key not listed": {otherKey, nil, ap.CodeInvalidRequest, ap.RefusalNotEnrolled},
		"list unusable":       {leaseFor(webServer), func(h *listHarness) { h.breakList(); h.list.Reload() }, ap.CodeInvalidRequest, ap.RefusalListUnusable},
		"reads stopped":       {leaseFor(webServer), func(h *listHarness) { h.must(h.leases.Stop()) }, ap.CodeInvalidRequest, ap.RefusalReadsStopped},
		"signer locked":       {leaseFor(webServer), func(h *listHarness) { h.must(h.service.Lock("test", Operator{})) }, ap.CodeLifecycleUnavailable, ""},
		"login not allowed":   {leaseFor(webServer), func(h *listHarness) { h.runtime.config.AllowedUIDs = []uint32{1001} }, ap.CodeNotFound, ""},
	} {
		t.Run(name, func(t *testing.T) {
			withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
				if c.setUp != nil {
					c.setUp(h)
				}
				answer := approvalResponse(t, aw.KindReadLease, []byte(h.answered(c.request)), c.code)
				if refusal, _ := ap.ParseRefusal(answer.Error.Message); refusal != c.refusal {
					t.Fatalf("refused with %q, want %q", answer.Error.Message, c.refusal)
				}
				row := c.refusal
				if row == "" {
					row = string(c.code)
				}
				h.wantRows("", "local-uid:1000 refused{"+row+"}")
				if got := h.leases.Reading(h.clock.Wall()); got != nil {
					t.Fatalf("%q count as read", got)
				}
			})
		})
	}
}

// The signer's file reads-stopped is its own, and only the stop that a person
// saw can be ended.
func TestStopReadsSurvivesARestart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	open := func() *ReadLeases {
		t.Helper()
		leases, err := OpenReadLeases(dir)
		if err != nil {
			t.Fatal(err)
		}
		return leases
	}
	stopped := func(want bool) time.Time {
		t.Helper()
		since, got := open().Stopped()
		if got != want {
			t.Fatalf("MUTATION-EFFECT reads-stop-lost\nstopped %v, want %v", got, want)
		}
		return since
	}
	try := func(err, want error) {
		t.Helper()
		if err != want {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	stopped(false)
	try(open().Stop(), nil)
	first := stopped(true)
	try(open().Stop(), nil)
	if again := stopped(true); !again.Equal(first) {
		t.Fatal("a second Stop is another stop")
	}
	try(open().Allow(first), nil)
	stopped(false)
	try(open().Allow(first), nil)

	try(open().Stop(), nil)
	later := first.Add(time.Second)
	if err := os.Chtimes(filepath.Join(dir, "reads-stopped"), later, later); err != nil {
		t.Fatal(err)
	}
	try(open().Allow(first), ErrReadsStoppedAgain)
	stopped(true)
	try(open().Allow(later), nil)
	stopped(false)

	// Whatever else keeps the signer from looking means stopped.
	unreadable := &ReadLeases{stopPath: filepath.Join(dir, "lease.key", "reads-stopped")}
	if since, got := unreadable.Stopped(); !got || !since.IsZero() {
		t.Fatalf("stopped %v since %v", got, since)
	}
}

func TestReadLeaseKeyFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "lease.key")
	first, err := OpenReadLeases(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	if again, err := OpenReadLeases(dir); err != nil || !again.key.Equal(first.key) {
		t.Fatalf("MUTATION-EFFECT lease-key-remade\nanother key at the second start (%v)", err)
	}
	damaged := bytes.Repeat([]byte{1}, ed25519.PrivateKeySize)
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadLeases(dir); err == nil {
		t.Fatal("MUTATION-EFFECT lease-key-remade\na damaged key is used")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, damaged) {
		t.Fatalf("the damaged key was replaced (%v)", err)
	}
}

func TestReadLeaseThroughAForwarder(t *testing.T) {
	t.Parallel()
	d, _ := newRotation(t)
	frame := bytes.TrimSpace(approvalFixture(t, "local/request-read-lease.json"))
	answer := approvalFixture(t, "local/response-read-lease.json")
	for name, c := range map[string]struct {
		status int
		body   []byte
		code   ap.Code
	}{
		"lease":           {http.StatusOK, answer, ""},
		"machine revoked": {http.StatusUnauthorized, []byte(`{"error":"unauthorized"}`), ap.CodeNotFound},
		"older server":    {http.StatusNotFound, approvalFixture(t, "hosted/response-not-found.json"), ap.CodeSignerIncompatible},
		"server down":     {http.StatusBadGateway, []byte("bad gateway"), ap.CodeLifecycleUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			service, _ := signingKeysService(t, d, forwardTo(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.status)
				_, _ = w.Write(bytes.TrimSpace(c.body))
			}))
			got := hostedFrame(t, service, &signingKeysPeer, frame)
			approvalResponse(t, aw.KindReadLease, got, c.code)
			if c.code == "" && !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(answer)) {
				t.Fatalf("got %s, want %s", got, answer)
			}
		})
	}

	// A signer without a lease key answers like one from before the request.
	local, _ := signingKeysService(t, d, nil)
	if got := hostedFrame(t, local, &signingKeysPeer, frame); !strings.Contains(string(got), "unsupported kind") {
		t.Fatalf("got %s", got)
	}
}
