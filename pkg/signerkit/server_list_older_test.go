package signerkit

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
)

const (
	saysChanged  = `"error":"` + ap.RefusalListChanged + `: `
	saysTooOld   = `"error":"` + ap.RefusalClientTooOld + `: `
	saysUnlisted = `"error":"` + ap.RefusalNotEnrolled + `: `
	saysMismatch = `"error":"` + ap.RefusalNameMismatch + `: `
)

// approveAfter is a person who says yes right after something else happened.
type approveAfter struct {
	StubBackend
	fn func()
}

func (b *approveAfter) yes() (<-chan Result, error) {
	b.fn()
	ch := make(chan Result, 1)
	ch <- Result{Status: StatusApproved, ApprovedBy: st.Operator}
	return ch, nil
}
func (b *approveAfter) Request(context.Context, ApprovalRequest) (<-chan Result, error) {
	return b.yes()
}
func (b *approveAfter) RequestTransfer(context.Context, TransferApprovalRequest) (<-chan Result, error) {
	return b.yes()
}
func (b *approveAfter) RequestRegisterKey(context.Context, RegisterApprovalRequest) (<-chan Result, error) {
	return b.yes()
}

// withoutRuntime is the same signer with a backend that asks directly, so that a
// test can act between the approval and the signature.
func (h *listHarness) withoutRuntime(fn func()) *Service {
	h.t.Helper()
	audit, err := OpenAuditLog(filepath.Join(h.t.TempDir(), "audit.jsonl"))
	h.must(err)
	s, err := New(Config{Signer: h.signer, Backend: &approveAfter{fn: fn}, Audit: audit, XferRegistry: h.registry, ServerList: h.list, NowFunc: h.clock.Wall})
	h.must(err)
	h.t.Cleanup(func() { s.Close(); audit.Close() })
	return s
}

// Every request that depends on a server, at both places where the list is
// asked: when it arrives, and right before something is signed or saved. The
// change in between comes without a sweep, so only the check itself protects.
func TestLocalCheckPoints(t *testing.T) {
	unlisted := func(h *listHarness) map[string]any {
		box, id := keyPair(9)
		app := legacyFingerprint("app-1")
		return map[string]any{
			"sign":     signRequest{Kind: "sign", RequestID: "older", Commands: []signRequestCmd{{Server: "web-1", Host: app, Cmd: "id", TTLSec: 60, Net: true, Reason: "check"}}},
			"register": registerXferKeyRequest{Kind: "register_xfer_key", RequestID: "older", HostFP: app, Label: "web-1", BoxPub: box, IDPub: id},
		}
	}
	t.Run("arrival", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.registerBoth()
			for kind, d := range map[string]ap.ApprovalDraft{"job": h.job(1, "app-1"), "grant": h.grant(2, "app-1")} {
				_, err := h.engine().Submit(t.Context(), st.PrincipalA, d)
				if err == nil {
					t.Fatalf("%s for an unlisted server accepted", kind)
				}
				requireRefusal(t, err, ap.RefusalNotEnrolled)
			}
			transfer := h.transfer(3)
			app := routeTo("app-1")
			transfer.Transfer.Destination.Target, transfer.Transfer.Destination.RegistryEntryDigest = app, app.Digest()
			_, err := h.engine().Submit(t.Context(), st.PrincipalA, transfer)
			requireRefusal(t, err, ap.RefusalNotEnrolled)
			for kind, request := range unlisted(h) {
				if got := h.answered(request); !strings.Contains(got, `"error":"server_`) {
					t.Fatalf("older %s: %s", kind, got)
				}
			}
			if got := h.answered(h.olderRequests()["transfer"]); !strings.Contains(got, saysTooOld) {
				t.Fatalf("older transfer: %s", got)
			}
			if len(h.older.delivered) != 0 {
				t.Fatal("a person was asked")
			}
			// A grant signs nothing by itself, so the older request for one isn't held
			// against the list.
			_, done := h.frame(grantRequest{Kind: "request_grant", RequestID: "older", Alias: "app-1", Scope: "all", DurationSec: 60})
			if len(h.older.delivered) != 1 {
				t.Fatal("no card for an older grant")
			}
			h.tapOlder(ap.VoteDeny)
			<-done
		})
	})
	t.Run("before signing", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			h.registerBoth()
			h.submit(h.job(1, "web-1"), h.transfer(2), h.grant(3, "web-1"), h.enrollment(4, false, moved(webServer, "admin")))
			h.approve(1, 2, 3)
			h.submit(h.job(5, "web-1"))
			h.save(true, moved(webServer, "root"), dbServer)
			h.approve(4)
			h.wantOutcome(4, ap.EnrollFailed, ap.EnrollListChanged)
			for _, n := range []int{1, 2, 5} {
				h.wantClaim(n, ap.ClaimMaterializationError, ap.MintReasonRevoked)
			}
			if h.signer.calls != 0 {
				t.Fatalf("%d signatures", h.signer.calls)
			}
		})
	})
	t.Run("off", func(t *testing.T) {
		withList(t, false, nil, func(t *testing.T, h *listHarness) {
			h.registerBoth()
			h.submit(h.job(1, "app-1"), h.transfer(2))
			h.approve(1, 2)
			h.wantClaim(1, ap.ClaimSignatures, "")
			h.wantClaim(2, ap.ClaimSignatures, "")
			for kind, request := range h.olderRequests() {
				got, done := h.frame(request)
				h.tapOlder(ap.VoteApprove)
				h.must(<-done)
				if !strings.Contains(got.String(), `"status":"approved"`) {
					t.Fatalf("older %s: %s", kind, got)
				}
			}
		})
	})
}

// The list changes after the person said yes and before the signature. Each
// older request holds itself against the list once more.
func TestOlderSignHoldsBeforeSigning(t *testing.T) {
	for _, c := range []struct {
		name, kind string
		on         bool
	}{{"sign", "sign", true}, {"sign, rule turns on", "sign", false}, {"transfer, rule turns on", "transfer", false}, {"register", "register", true}} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, c.on, bothServers, func(t *testing.T, h *listHarness) {
				h.registerBoth()
				request := h.olderRequests()[c.kind]
				h.service = h.withoutRuntime(func() {})
				if got := h.answered(request); !strings.Contains(got, `"status":"approved"`) {
					t.Fatalf("without a change: %s", got)
				}
				h.registerBoth()
				signed := h.signer.calls
				h.service = h.withoutRuntime(func() { h.save(true, moved(webServer, "root"), dbServer) })
				got := h.answered(request)
				if !strings.Contains(got, `"status":"error"`) || !strings.Contains(got, saysChanged) || strings.Contains(got, `"sig`) || h.signer.calls != signed {
					t.Fatalf("MUTATION-EFFECT local-older-sign-skips-while\n%s, %d signatures", got, h.signer.calls-signed)
				}
				h.wantKeys(legacyFingerprint("web-1"), "web-1", 7)
			})
		})
	}
}

// A removal can't come between the check and the signature of an older request.
func TestOlderSignAndRemovalTakeTurns(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		var wait func()
		h.signer.before = func() {
			h.signer.before = nil
			engine := h.engine()
			wait = h.during(func() {
				if _, err := engine.RemoveServer(webServer, st.Operator); err != nil {
					t.Error(err)
				}
			})
			h.wantListedLocked("db-1", "web-1")
		}
		h.service = h.withoutRuntime(func() {})
		if got := h.answered(h.olderRequests()["sign"]); !strings.Contains(got, `"status":"approved"`) {
			t.Fatal(got)
		}
		wait()
		h.wantListed("db-1")
		if got := h.answered(h.olderRequests()["sign"]); !strings.Contains(got, saysUnlisted) {
			t.Fatal(got)
		}
	})
}

// An open card of an older request ends with its server, and tells both sides.
func TestOlderCardEndsOnListChange(t *testing.T) {
	turnOn := func(h *listHarness) { h.approve(1) }
	remove := func(h *listHarness) {
		change, err := h.engine().RemoveServer(webServer, st.Operator)
		h.must(err)
		if change.Ended != 1 {
			h.t.Fatalf("ended %d", change.Ended)
		}
	}
	for _, c := range []struct {
		name, kind string
		on         bool
		change     func(h *listHarness)
	}{
		{"sign, removal", "sign", true, remove},
		{"register, removal", "register", true, remove},
		{"sign, rule turns on", "sign", false, turnOn},
		{"transfer, rule turns on", "transfer", false, turnOn},
		{"register, rule turns on", "register", false, turnOn},
	} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, c.on, bothServers, func(t *testing.T, h *listHarness) {
				h.registerBoth()
				h.submit(h.enrollment(1, true, newServer("app-1")))
				got, done := h.frame(h.olderRequests()[c.kind])
				c.change(h)
				h.must(<-done)
				if !strings.Contains(got.String(), saysChanged) || h.signer.calls != 0 {
					t.Fatalf("%s, %d signatures", got, h.signer.calls)
				}
				if tap := h.tapOlder(ap.VoteApprove); tap.Resolved || tap.Answer != lc.LegacyTapRefused {
					t.Fatalf("a tap on the ended card: %+v", tap)
				}
				if !slices.Equal(h.older.statuses, []string{lc.LegacyListChanged}) {
					t.Fatalf("card says %q", h.older.statuses)
				}
				h.wantKeys(legacyFingerprint("web-1"), "web-1", 7)
			})
		})
	}
	// A card whose server is still listed stays.
	t.Run("other server", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			got, done := h.frame(h.olderRequests()["sign"])
			change, err := h.engine().RemoveServer(dbServer, st.Operator)
			h.must(err)
			if change.Ended != 0 {
				t.Fatalf("ended %d", change.Ended)
			}
			h.tapOlder(ap.VoteApprove)
			h.must(<-done)
			if !strings.Contains(got.String(), `"status":"approved"`) {
				t.Fatal(got)
			}
		})
	})
	// No change tells the service: the tap finds it out.
	t.Run("without a sweep", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			got, done := h.frame(h.olderRequests()["sign"])
			h.save(true, dbServer)
			if tap := h.tapOlder(ap.VoteApprove); tap.Answer != lc.LegacyTapRefused {
				t.Fatalf("tap: %+v", tap)
			}
			h.must(<-done)
			if !strings.Contains(got.String(), saysChanged) || h.signer.calls != 0 {
				t.Fatal(got)
			}
		})
	})
	// An unreadable list ends nothing, and no tap counts as an approval.
	t.Run("unusable", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			got, done := h.frame(h.olderRequests()["sign"])
			good := h.breakList()
			h.list.Reload()
			if tap := h.tapOlder(ap.VoteApprove); tap.Resolved || !strings.Contains(tap.Answer, "can't read its server list") {
				t.Fatalf("tap: %+v", tap)
			}
			h.repairList(good)
			h.list.Reload()
			h.tapOlder(ap.VoteApprove)
			h.must(<-done)
			if !strings.Contains(got.String(), `"status":"approved"`) {
				t.Fatal(got)
			}
		})
	})
}

// EndStale passes over a card that is not live yet, so DeliverLegacy must
// re-check Holds once delivery finishes.
func TestOlderCardRemovedDuringDeliveryEnds(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.older.onDeliver = func() {
			if _, err := h.engine().RemoveServer(webServer, st.Operator); err != nil {
				t.Error(err)
			}
		}
		got, done := h.frame(h.olderRequests()["sign"])
		select {
		case err := <-done:
			h.must(err)
		default:
			h.tapOlder(ap.VoteDeny)
			<-done
			t.Fatal("MUTATION-EFFECT local-deliver-skips-stale-check\nthe card stayed open after its server was removed during delivery")
		}
		if !strings.Contains(got.String(), saysChanged) || h.signer.calls != 0 {
			t.Fatalf("%s, %d signatures", got, h.signer.calls)
		}
		if !slices.Equal(h.older.statuses, []string{lc.LegacyListChanged}) {
			t.Fatalf("card says %q", h.older.statuses)
		}
	})
}

// While the list can't be read, an approving tap is refused, but a denying tap
// still denies the open older card.
func TestOlderCardDenyWorksWhileListUnusable(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		got, done := h.frame(h.olderRequests()["sign"])
		good := h.breakList()
		h.list.Reload()
		tap := h.tapOlder(ap.VoteDeny)
		if !tap.Resolved || tap.Answer != "denied" {
			h.repairList(good)
			h.list.Reload()
			h.tapOlder(ap.VoteDeny)
			<-done
			t.Fatalf("MUTATION-EFFECT local-legacy-deny-blocked-unusable\ndeny tap while list unusable: %+v", tap)
		}
		h.must(<-done)
		if !strings.Contains(got.String(), `"status":"denied"`) || h.signer.calls != 0 {
			t.Fatalf("%s, %d signatures", got, h.signer.calls)
		}
	})
}

func TestRegisterRefusedAfterRemoval(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		_, err := h.engine().RemoveServer(webServer, st.Operator)
		h.must(err)
		if got := h.answered(h.olderRequests()["register"]); !strings.Contains(got, saysUnlisted) {
			t.Fatal(got)
		}
		h.wantKeys(legacyFingerprint("web-1"), "", 0)
	})
}

// The keys go under every host key of the listed server, not only the one that
// the client knows.
func TestRegisterWritesEveryFingerprint(t *testing.T) {
	two := webServer
	two.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
	slices.Sort(two.Fingerprints)
	for on, second := range map[bool]byte{true: 9, false: 0} {
		withList(t, on, []ap.ServerEntry{two, dbServer}, func(t *testing.T, h *listHarness) {
			got, done := h.frame(h.olderRequests()["register"])
			h.tapOlder(ap.VoteApprove)
			h.must(<-done)
			if !strings.Contains(got.String(), `"status":"approved"`) {
				t.Fatal(got)
			}
			h.wantKeys(legacyFingerprint("web-1"), "web-1", 9)
			if on {
				if _, ok := h.registry.keys()(legacyFingerprint("web-1b")); !ok {
					t.Fatal("MUTATION-EFFECT keys-register-one-fp-only\nsecond host key did not receive transfer keys")
				}
			}
			h.wantKeys(legacyFingerprint("web-1b"), "web-1", second)
		})
	}
}

// The name comes from the list, also when the client uses another spelling. An
// unknown one is refused.
func TestRegisterLabelFromList(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		request := h.olderRequests()["register"].(registerXferKeyRequest)
		request.Label = "WEB-1"
		_, done := h.frame(request)
		if card := h.lastOlderCard(); !strings.Contains(card, "web-1") {
			t.Fatalf("card:\n%s", card)
		}
		h.tapOlder(ap.VoteApprove)
		h.must(<-done)
		h.wantKeys(legacyFingerprint("web-1"), "web-1", 9)
	})
}

// Two names for one machine share the transfer keys, and the card says whose
// keys go.
func TestRegisterUnderSecondHostKeySaysReplaces(t *testing.T) {
	two := webServer
	two.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
	slices.Sort(two.Fingerprints)
	withList(t, true, []ap.ServerEntry{two}, func(t *testing.T, h *listHarness) {
		box, id := keyPair(7)
		h.must(h.registry.Register(legacyFingerprint("web-1"), "web-1", box, id))
		request := h.olderRequests()["register"].(registerXferKeyRequest)
		request.HostFP = legacyFingerprint("web-1b") // it has no keys yet
		_, done := h.frame(request)
		if card := h.lastOlderCard(); !strings.Contains(strings.ToLower(card), "replace") {
			t.Fatalf("the card doesn't say that keys are replaced:\n%s", card)
		}
		h.tapOlder(ap.VoteApprove)
		h.must(<-done)
		// No host key keeps the old ones.
		h.wantKeys(legacyFingerprint("web-1"), "web-1", 9)
		h.wantKeys(legacyFingerprint("web-1b"), "web-1", 9)
	})
}

// Changing only the identity key while keeping the box key still replaces the
// server's transfer keys and must say REPLACES on the card.
func TestRegisterReplacedDetectsIDPubOnlyChange(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		box1, id1 := keyPair(7)
		_, id2 := keyPair(9)
		h.must(h.registry.Register(webServer.Fingerprints[0], "web-1", box1, id1))
		req := h.registration("id-only", 7)
		req.IDPub = id2
		_, done := h.frame(req)
		card := h.lastOlderCard()
		h.tapOlder(ap.VoteDeny)
		h.must(<-done)
		if !strings.Contains(card, "REPLACES") {
			t.Fatalf("MUTATION-EFFECT keys-replaced-ignores-idpub\ncard hides replacement when only id_pub changes:\n%s", card)
		}
	})
}

// registration asks to save the keys n for the host key of web-1.
func (h *listHarness) registration(id string, n byte) registerXferKeyRequest {
	r := h.olderRequests()["register"].(registerXferKeyRequest)
	r.RequestID = id
	r.BoxPub, r.IDPub = keyPair(n)
	return r
}

// A person approves what the card says about the transfer keys in use. If they
// changed since, the card ends, whoever changed them, and also while the signer
// checks no names or keeps no list.
func TestRegisterCardOvertaken(t *testing.T) {
	register := func(h *listHarness) {
		got, done := h.frame(h.registration("first", 7))
		h.tapOlder(ap.VoteApprove)
		h.must(<-done)
		if !strings.Contains(got.String(), `"status":"approved"`) {
			h.t.Fatal(got)
		}
	}
	enroll := func(e ap.ServerEntry) func(h *listHarness) {
		return func(h *listHarness) {
			d := h.enrollment(1, false, e)
			d.EnrollServers.Servers[0].BoxPub, d.EnrollServers.Servers[0].IDPub = keyPair(7)
			h.submit(d)
			h.approve(1)
			h.wantOutcome(1, ap.EnrollApplied, "")
		}
	}
	drop := func(h *listHarness) { h.must(h.registry.RegisterAll(nil, webServer.Fingerprints)) }
	for _, c := range []struct {
		name    string
		on      bool
		entries []ap.ServerEntry
		noList  bool
		before  byte // the keys in use when the card goes out
		change  func(h *listHarness)
		after   byte
	}{
		{name: "on, registration", on: true, entries: bothServers, change: register, after: 7},
		{name: "on, enrollment that only brings keys", on: true, entries: bothServers, change: enroll(webServer), after: 7},
		{name: "off, registration", entries: bothServers, change: register, after: 7},
		{name: "off, enrollment of a listed server", entries: bothServers, change: enroll(moved(webServer, "root")), after: 7},
		{name: "off, enrollment of a new server", change: enroll(webServer), after: 7},
		{name: "no list, registration", noList: true, change: register, after: 7},
		{name: "on, keys dropped", on: true, entries: bothServers, before: 7, change: drop},
	} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, c.on, c.entries, func(t *testing.T, h *listHarness) {
				if c.noList {
					h.service.daemon.ServerList = nil
				}
				if c.before != 0 {
					box, id := keyPair(c.before)
					h.must(h.registry.Register(webServer.Fingerprints[0], "web-1", box, id))
				}
				got, done := h.frame(h.registration("overtaken", 9))
				if card := h.lastOlderCard(); strings.Contains(card, "REPLACES") != (c.before != 0) {
					t.Fatalf("card:\n%s", card)
				}
				c.change(h)
				if tap := h.tapOlderCard(0, ap.VoteApprove); tap.Resolved || tap.Answer != lc.LegacyTapRefused {
					t.Fatalf("tap: %+v", tap)
				}
				h.must(<-done)
				if !strings.Contains(got.String(), saysChanged) {
					t.Fatal(got)
				}
				if last := h.older.statuses[len(h.older.statuses)-1]; last != lc.LegacyListChanged {
					t.Fatalf("card says %q", h.older.statuses)
				}
				h.wantKeys(webServer.Fingerprints[0], "web-1", c.after)
			})
		})
	}
	// The other order: the enrollment's card is the one that is overtaken.
	t.Run("enrollment after a registration", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			d := h.enrollment(1, false, moved(webServer, "root"))
			d.EnrollServers.Servers[0].BoxPub, d.EnrollServers.Servers[0].IDPub = keyPair(9)
			h.submit(d)
			register(h)
			h.approve(1)
			h.wantOutcome(1, ap.EnrollFailed, ap.EnrollListChanged)
			h.wantKeys(webServer.Fingerprints[0], "web-1", 7)
		})
	})
	// The keys stay, but they belong to one more server now, which the card doesn't
	// name.
	t.Run("one more server", func(t *testing.T) {
		two := webServer
		two.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
		slices.Sort(two.Fingerprints)
		withList(t, true, []ap.ServerEntry{two}, func(t *testing.T, h *listHarness) {
			box, id := keyPair(7)
			h.must(h.registry.RegisterAll([]XferEntry{{two.Fingerprints[0], "web-1", box, id}, {two.Fingerprints[1], "web-1", box, id}}, nil))
			got, done := h.frame(h.registration("overtaken", 9))
			other := moved(newServer("web-1-root"), "root")
			other.Fingerprints = []string{legacyFingerprint("web-1b")}
			h.submit(h.enrollment(1, false, other))
			h.approve(1)
			h.wantOutcome(1, ap.EnrollApplied, "")
			h.tapOlder(ap.VoteApprove)
			h.must(<-done)
			if !strings.Contains(got.String(), saysChanged) {
				t.Fatal(got)
			}
		})
	})
	// Nothing that the card says has changed.
	t.Run("same keys", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			got, done := h.frame(h.registration("again", 7))
			register(h)
			h.tapOlderCard(0, ap.VoteApprove)
			h.must(<-done)
			if !strings.Contains(got.String(), `"status":"approved"`) {
				t.Fatal(got)
			}
		})
	})
}

// The keys change after the person said yes and before they are saved.
func TestRegisterHoldsBeforeSaving(t *testing.T) {
	for name, on := range map[string]bool{"on": true, "off": false, "no list": false} {
		t.Run(name, func(t *testing.T) {
			withList(t, on, bothServers, func(t *testing.T, h *listHarness) {
				box, id := keyPair(7)
				h.service = h.withoutRuntime(func() { h.must(h.registry.Register(webServer.Fingerprints[0], "web-1", box, id)) })
				if name == "no list" {
					h.service.daemon.ServerList = nil
				}
				if got := h.answered(h.registration("older", 9)); !strings.Contains(got, saysChanged) {
					t.Fatalf("MUTATION-EFFECT keys-register-skips-overtaken\n%s", got)
				}
				h.wantKeys(webServer.Fingerprints[0], "web-1", 7)
			})
		})
	}
}

// Two registrations are approved at once. The second finds the keys of the
// first, which its card did not name.
func TestRegisterTwiceAtOnce(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		var both sync.WaitGroup
		h.service = h.withoutRuntime(func() { both.Done(); both.Wait() })
		for range 20 {
			h.must(h.registry.RegisterAll(nil, webServer.Fingerprints))
			both.Add(2)
			a, doneA := h.frame(h.registration("a", 7))
			b, doneB := h.frame(h.registration("b", 9))
			h.must(<-doneA)
			h.must(<-doneB)
			saved := byte(7)
			if strings.Contains(a.String(), saysChanged) {
				a, b, saved = b, a, 9
			}
			if !strings.Contains(a.String(), `"status":"approved"`) || !strings.Contains(b.String(), saysChanged) {
				t.Fatalf("%s%s", a, b)
			}
			h.wantKeys(webServer.Fingerprints[0], "web-1", saved)
		}
	})
}

// The row of an approved registration says what was saved, so that a search for
// the server finds it.
func TestRegisterAuditSaysWhatIsSaved(t *testing.T) {
	two := webServer
	two.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
	slices.Sort(two.Fingerprints)
	asked := `register_xfer_key host=` + legacyFingerprint("web-1") + ` label=scratch box`
	askedFor := []string{legacyFingerprint("web-1")}
	for _, c := range []struct {
		name, decision, status string
		on                     bool
		want                   string
		servers                []string
	}{
		{"on", ap.VoteApprove, "approved", true, `register_xfer_key host=` + strings.Join(two.Fingerprints, ",") + ` label=web-1 client_label="scratch box"`, two.Fingerprints},
		{"off", ap.VoteApprove, "approved", false, asked, askedFor},
		{"denied", ap.VoteDeny, "denied", true, asked, askedFor},
	} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, c.on, []ap.ServerEntry{two}, func(t *testing.T, h *listHarness) {
				request := h.registration("older", 9)
				request.Label = "scratch box"
				_, done := h.frame(request)
				h.tapOlder(c.decision)
				h.must(<-done)
				rows := h.auditRows()
				row := rows[len(rows)-1]
				if row.Status != c.status || row.ApprovedBy != st.Operator || !slices.Equal(row.Commands, []string{c.want}) || !slices.Equal(row.Servers, c.servers) {
					t.Fatalf("row %+v\nwant %s", row, c.want)
				}
			})
		})
	}
}

// A changed host key takes the transfer keys of the old one away.
func TestRotateLeavesNoOldKey(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		rotated := webServer
		rotated.Fingerprints = []string{legacyFingerprint("web-1-new")}
		d := h.enrollment(1, false, rotated)
		d.EnrollServers.Servers[0].BoxPub, d.EnrollServers.Servers[0].IDPub = keyPair(9)
		h.submit(d)
		h.approve(1)
		h.wantOutcome(1, ap.EnrollApplied, "")
		h.wantKeys(legacyFingerprint("web-1-new"), "web-1", 9)
		for n, fp := range map[int]string{2: "web-1", 3: "web-1-new"} {
			transfer := h.transfer(n)
			target := routeTo(fp)
			target.ServerAlias = "web-1"
			transfer.Transfer.Source.Target, transfer.Transfer.Source.RegistryEntryDigest = target, target.Digest()
			_, err := h.engine().Submit(t.Context(), st.PrincipalA, transfer)
			if (err == nil) != (fp == "web-1-new") {
				t.Fatalf("a transfer with the host key of %s: %v", fp, err)
			}
		}
	})
}

// With the rule on, the older sign request serves only network reads: every
// current client asks for writes through the newer requests, which name the
// account.
func TestOlderSignRefusal(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		request := func(server, host string, net bool) signRequest {
			c := signRequestCmd{Server: server, Host: legacyFingerprint(host), Cmd: "cat /etc/hosts", TTLSec: 60, Net: net}
			if net {
				c.Reason = "check"
			}
			return signRequest{Kind: "sign", RequestID: "older", Commands: []signRequestCmd{c}}
		}
		for name, c := range map[string]struct {
			request signRequest
			want    string
		}{
			"write":       {request("web-1", "web-1", false), saysTooOld},
			"wrong name":  {request("db-1", "web-1", true), saysMismatch},
			"unlisted":    {request("app-1", "app-1", true), saysUnlisted},
			"unknown key": {request("web-1", "app-1", true), saysMismatch},
		} {
			if got := h.answered(c.request); !strings.Contains(got, c.want) || !strings.Contains(got, `"status":"error"`) {
				t.Errorf("%s: %s, want %s", name, got, c.want)
			}
		}
		got, done := h.frame(request("web-1", "web-1", true))
		h.tapOlder(ap.VoteApprove)
		h.must(<-done)
		if !strings.Contains(got.String(), `"status":"approved"`) || h.signer.calls != 1 {
			t.Fatal(got)
		}
	})
}

// The refusal comes before the key lookups: it says nothing about which servers
// have transfer keys.
func TestOlderTransferRefusedWhileOn(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		without := h.answered(h.olderRequests()["transfer"])
		h.registerBoth()
		with := h.answered(h.olderRequests()["transfer"])
		if !strings.Contains(with, saysTooOld) || with != without || h.signer.calls != 0 {
			t.Fatalf("with keys %s, without %s", with, without)
		}
	})
}

// server_lookup_v2 is answered from the list, on the socket.
func TestLocalServerLookup(t *testing.T) {
	withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		ask := aw.ServerLookupRequest{ApprovalProto: aw.Proto, Kind: aw.KindServerLookup, Servers: []aw.ServerQuery{aw.ServerQuery(webServer), aw.ServerQuery(newServer("app-1"))}}
		answer := approvalResponse(t, aw.KindServerLookup, []byte(h.answered(ask)), "").ServerLookup
		if answer.Checks || !answer.TransferKeys || !answer.Servers[0].Listed || answer.Servers[1].Listed {
			t.Fatalf("answer %+v", answer)
		}
		// Another label on the transfer keys differs from what the client has.
		box, id := keyPair(7)
		h.must(h.registry.Register(legacyFingerprint("web-1"), "old-name", box, id))
		answer = approvalResponse(t, aw.KindServerLookup, []byte(h.answered(ask)), "").ServerLookup
		if !answer.Servers[0].Differs {
			t.Fatalf("answer %+v", answer)
		}
		h.breakList()
		h.list.Reload()
		got := h.answered(ask)
		if !strings.Contains(got, ap.RefusalListUnusable) {
			t.Fatal(got)
		}
	})
}

// A refusal of the list is written with its name, at every way in, since a wrong
// name is what an attack looks like.
func TestRefusalAuditNamesReason(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.registerBoth()
		submit := func(d ap.ApprovalDraft) any {
			return aw.SubmitRequest{ApprovalProto: aw.Proto, Kind: aw.KindSubmit, Draft: d}
		}
		wrong := h.job(1, "web-1")
		wrong.CommandJob.Steps[0].Target.ServerAlias = "db-1"
		wrong.CommandJob.Steps[0].RegistryEntryDigest = wrong.CommandJob.Steps[0].Target.Digest()
		older := h.olderRequests()
		wrongSign := older["sign"].(signRequest)
		wrongSign.Commands = slices.Clone(wrongSign.Commands)
		wrongSign.Commands[0].Server = "db-1"
		wrongRegister := older["register"].(registerXferKeyRequest)
		wrongRegister.HostFP = legacyFingerprint("app-1")
		wrongRegister.Label = "app-1"
		unlistedTransfer := h.transfer(3)
		app := routeTo("app-1")
		unlistedTransfer.Transfer.Source.Target, unlistedTransfer.Transfer.Source.RegistryEntryDigest = app, app.Digest()
		seen := 0
		for _, c := range []struct {
			name    string
			request any
			want    string
		}{
			{"job", submit(wrong), ap.RefusalNameMismatch},
			{"grant", submit(h.grant(2, "app-1")), ap.RefusalNotEnrolled},
			{"transfer", submit(unlistedTransfer), ap.RefusalNotEnrolled},
			{"enrollment", submit(h.enrollment(4, false, webServer)), ap.RefusalEnroll},
			{"older sign", wrongSign, ap.RefusalNameMismatch},
			{"older transfer", older["transfer"], ap.RefusalClientTooOld},
			{"older register", wrongRegister, ap.RefusalNotEnrolled},
		} {
			if got := h.answered(c.request); !strings.Contains(got, c.want+": ") {
				t.Fatalf("%s: %s", c.name, got)
			}
			rows := h.audits("refused{")
			if len(rows) != seen+1 || rows[seen].Approval.Transition != "refused{"+c.want+"}" || rows[seen].Status != "error" {
				t.Fatalf("%s: %d rows, last %+v", c.name, len(rows), rows[len(rows)-1].Approval)
			}
			seen++
		}
		// What an older request asked for is in its row.
		if rows := h.audits("refused{" + ap.RefusalNameMismatch); !slices.Contains(rows[len(rows)-1].Commands, "cat /etc/hosts") {
			t.Fatalf("row %+v", rows[len(rows)-1])
		}
		_, done := h.frame(older["sign"])
		h.save(true, dbServer)
		h.tapOlder(ap.VoteApprove)
		h.must(<-done)
		if rows := h.audits("refused{" + ap.RefusalListChanged); len(rows) != 1 {
			t.Fatalf("%d rows for a list that changed", len(rows))
		}
	})
}

// Each change of the list and what it ended leave a row with the operator.
func TestServerAuditRows(t *testing.T) {
	withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
		h.submit(h.job(1, "web-1"), h.job(2, "web-1"), h.enrollment(3, false, newServer("app-1")))
		h.approve(2, 3)
		h.submit(h.enrollment(4, false, newServer("app-2")))
		h.failWrites(false, false)
		h.approve(4)
		_, err := h.engine().RemoveServer(webServer, "telegram:77")
		h.must(err)
		h.settle()
		rows := map[string]string{} // request ID and transition, to the operator
		for _, row := range h.audits("") {
			rows[row.RequestID+" "+row.Approval.Transition] = row.Approval.DecidedBy
		}
		for want, by := range map[string]string{
			st.ID(1) + " decision{" + ap.RefusalListChanged + "}": "telegram:77",
			st.ID(2) + " revoked{operator:telegram:77}":           "",
			st.ID(3) + " decision":                                st.Operator,
			st.ID(3) + " enroll{applied}":                         "",
			st.ID(4) + " enroll{" + ap.EnrollWriteFailed + "}":    "",
		} {
			if got, ok := rows[want]; !ok || got != by {
				t.Errorf("row %q by %q, want by %q", want, got, by)
			}
		}
		if t.Failed() {
			t.Logf("rows: %+v", rows)
		}
	})
}
