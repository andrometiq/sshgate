package signerkit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func TestXferRegistryBothLists(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "xfer-registry.json")
	load := func(text string) (*XferRegistry, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadXferRegistry(path)
	}
	box, id := keyPair(1)
	box2, id2 := keyPair(2)
	keys := `"label":"web-1","box_pub":"` + box + `","id_pub":"` + id + `","added_at":"2026-01-02T03:04:05Z"`
	older := `{"version":1,"servers":{"fp-1":{` + keys + `}}}`

	r, err := load(older)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r.keys()("fp-1", ""); !ok || got != (serverlist.XferKeys{Label: "web-1", BoxPub: box, IDPub: id}) {
		t.Fatalf("a file of v0.3: %+v, %v", got, ok)
	}
	if _, ok := r.keys()("fp-1", "deploy"); ok {
		t.Fatal("a pair without an account belongs to one")
	}
	writes := 0
	r.write = func(path string, data []byte, mode os.FileMode) error {
		writes++
		return atomicWrite(path, data, mode)
	}
	saves := map[serverlist.XferSlot]serverlist.XferKeys{
		{Fingerprint: "fp-1", Account: "root"}:   {Label: "web-root", BoxPub: box2, IDPub: id2},
		{Fingerprint: "fp-1", Account: "deploy"}: {Label: "web-1", BoxPub: box, IDPub: id},
		{Fingerprint: "fp-0", Account: "root"}:   {Label: "other", BoxPub: box, IDPub: id},
		{Fingerprint: "fp-2"}:                    {Label: "third", BoxPub: box2, IDPub: id2},
	}
	if err := saveKeys(r, saves); err != nil || writes != 1 {
		t.Fatalf("%d writes, %v", writes, err)
	}
	saved, err := LoadXferRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*XferRegistry{r, saved} {
		for slot, want := range saves {
			if got, _ := r.keys()(slot.Fingerprint, slot.Account); got != want {
				t.Errorf("%+v: %+v, want %+v", slot, got, want)
			}
		}
		if len(r.servers) != 2 || len(r.accounts) != 3 {
			t.Errorf("%d and %d pairs", len(r.servers), len(r.accounts))
		}
	}
	// A signer of v0.3 reads the file and finds in servers what it knows.
	var file struct {
		Version  int
		Servers  map[string]struct{ Label string }
		Accounts []struct{ Fingerprint, Account string }
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil || file.Version != 1 || len(file.Servers) != 2 || file.Servers["fp-1"].Label != "web-1" {
		t.Errorf("%+v, %v", file, err)
	}
	if !slices.IsSortedFunc(file.Accounts, func(a, b struct{ Fingerprint, Account string }) int {
		return strings.Compare(a.Fingerprint+" "+a.Account, b.Fingerprint+" "+b.Account)
	}) {
		t.Errorf("the accounts are in no order: %+v", file.Accounts)
	}

	account := func(name, keys string) string { return `{"fingerprint":"fp-1","account":"` + name + `",` + keys + `}` }
	for name, accounts := range map[string]string{
		"twice":       account("root", keys) + "," + account("root", keys),
		"no account":  account("", keys),
		"bad account": account("ro ot", keys),
		"bad box key": account("root", strings.Replace(keys, box, "x", 1)),
		"bad id key":  account("root", strings.Replace(keys, id, "x", 1)),
	} {
		if _, err := load(`{"version":1,"servers":{},"accounts":[` + accounts + `]}`); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

// Requests that wait while the signer is updated carry this digest.
func TestTransferDigestUnchanged(t *testing.T) {
	t.Parallel()
	box, id := keyPair(1)
	r := &XferRegistry{servers: map[string]xferEntry{"fp-1": {label: "web-1", boxPub: box, idPub: id, addedAt: "2026-01-02T03:04:05Z"}},
		accounts: map[serverlist.XferSlot]xferEntry{}}
	sum := sha256.Sum256([]byte(`{"label":"web-1","box_pub":"` + box + `","id_pub":"` + id + `","added_at":"2026-01-02T03:04:05Z"}`))
	want := hex.EncodeToString(sum[:])
	route := ap.RouteSnapshot{TrustedHostFingerprint: "fp-1", ResolvedUser: "deploy"}
	for name, l := range map[string]serverlist.List{"no list": {}, "entries": {Entries: []ap.ServerEntry{webServer}}} {
		if got, err := r.pickLocked(l, route, false); err != nil || got.EntryDigest != want {
			t.Errorf("%s: digest %s, %v; want %s", name, got.EntryDigest, err, want)
		}
	}
	r.accounts[serverlist.XferSlot{Fingerprint: "fp-1", Account: "deploy"}] = r.servers["fp-1"]
	seen := map[string]string{want: "no account"}
	listed := webServer
	listed.Fingerprints = []string{"fp-1"}
	renamed := listed
	renamed.Name = "production"
	for name, l := range map[string]serverlist.List{"not listed": {}, "listed": {Entries: []ap.ServerEntry{listed}}, "renamed": {Entries: []ap.ServerEntry{renamed}}} {
		got, err := r.pickLocked(l, route, false)
		if err != nil || seen[got.EntryDigest] != "" {
			t.Errorf("%s: %v, the digest is that of %q", name, err, seen[got.EntryDigest])
		}
		seen[got.EntryDigest] = name
	}
}

// Identical transfer keys for two accounts must still have different digests.
func TestTransferDigestCoversAccount(t *testing.T) {
	t.Parallel()
	box, id := keyPair(1)
	entry := xferEntry{label: "web-1", boxPub: box, idPub: id, addedAt: "2026-01-02T03:04:05Z"}
	r := &XferRegistry{
		servers: map[string]xferEntry{},
		accounts: map[serverlist.XferSlot]xferEntry{
			{Fingerprint: "fp-1", Account: "deploy"}: entry,
			{Fingerprint: "fp-1", Account: "root"}:   entry,
		},
	}
	deploy, err := r.pickLocked(serverlist.List{}, ap.RouteSnapshot{TrustedHostFingerprint: "fp-1", ResolvedUser: "deploy"}, false)
	if err != nil {
		t.Fatal(err)
	}
	root, err := r.pickLocked(serverlist.List{}, ap.RouteSnapshot{TrustedHostFingerprint: "fp-1", ResolvedUser: "root"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if deploy.EntryDigest == root.EntryDigest {
		t.Fatalf("MUTATION-EFFECT keys-digest-omits-account\nsame digest %s for deploy and root", deploy.EntryDigest)
	}
}

// transferAs is a transfer from web-1's host as that account to db-1 as deploy.
func (h *listHarness) transferAs(n int, alias, account string) ap.ApprovalDraft {
	d := h.transfer(n)
	target := d.Transfer.Source.Target
	target.ServerAlias, target.ResolvedUser = alias, account
	d.Transfer.Source.Target, d.Transfer.Source.RegistryEntryDigest = target, target.Digest()
	return d
}

// wantSource checks the key that the card of request n names for web-1.
func (h *listHarness) wantSource(n, keys int, label, note string) {
	h.t.Helper()
	got := h.record(n).Payload.Plan.Transfer.Source
	if _, id := keyPair(byte(keys)); got.PublicKey != id || got.KeyLabel != label || got.KeyNote != note {
		h.t.Fatalf("request %d uses %s, named %q %q; want pair %d, %q %q", n, got.PublicKey, got.KeyLabel, got.KeyNote, keys, label, note)
	}
}

func TestTransferPicksPairOfAccount(t *testing.T) {
	root := moved(newServer("web-1"), "root")
	root.Name = "web-root"
	both := []ap.ServerEntry{webServer, root, dbServer}
	// Every pair is of another number: root's 1, deploy's 2, that of no account 3.
	stored := func(h *listHarness, accounts ...string) {
		h.hold(dbServer, "deploy", 8)
		for _, a := range accounts {
			h.hold(webServer, a, map[string]byte{"root": 1, "deploy": 2, "": 3}[a])
		}
	}
	for _, c := range []struct {
		name        string
		on          bool
		entries     []ap.ServerEntry
		stored      []string
		account     string
		keys        int // 0: refused
		label, note string
	}{
		{"on, own pair", true, both, []string{"root", "deploy", ""}, "deploy", 2, "web-1", ""},
		{"on, the other account", true, both, []string{"root", "deploy", ""}, "root", 1, "web-root", ""},
		{"on, no own pair", true, both, []string{"root", ""}, "deploy", 0, "", ""},
		{"on, an account that is not listed", true, bothServers, []string{"root", "deploy"}, "root", 0, "", ""},
		{"off, own pair", false, both, []string{"root", "deploy", ""}, "root", 1, "web-root", ""},
		{"off, own pair, not listed", false, bothServers, []string{"root", "deploy", ""}, "root", 1, "web-1", ap.KeyNotListed},
		{"off, no own pair", false, both, []string{"deploy", ""}, "root", 3, "web-1", ap.KeyNoAccount},
		{"off, no own pair and an empty list", false, nil, []string{"deploy", ""}, "root", 3, "web-1", ""},
		{"off, none", false, both, []string{"deploy"}, "root", 0, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			withList(t, c.on, c.entries, func(t *testing.T, h *listHarness) {
				stored(h, c.stored...)
				alias := "web-1"
				if c.on && c.account == "root" {
					alias = "web-root"
				}
				if c.keys == 0 {
					if _, err := h.engine().Submit(t.Context(), st.PrincipalA, h.transferAs(1, alias, c.account)); err == nil {
						t.Fatal("MUTATION-EFFECT keys-transfer-fallback-while-on\naccepted")
					}
					return
				}
				h.submit(h.transferAs(1, alias, c.account))
				h.wantSource(1, c.keys, c.label, c.note)
				h.approve(1)
				h.wantClaim(1, ap.ClaimSignatures, "")
				// Another pair of the account that is used ends the request, one of
				// another account doesn't.
				h.submit(h.transferAs(2, alias, c.account), h.transferAs(3, alias, c.account))
				h.approve(2, 3)
				h.hold(webServer, "somebody", 9)
				h.wantClaim(2, ap.ClaimSignatures, "")
				h.hold(webServer, c.account, 9)
				h.wantClaim(3, ap.ClaimMaterializationError, ap.MintReasonStaleTransferKey)
			})
		})
	}
	// The signatures of an older client name no account, so the list compares only
	// the host key. The account that the request names must be listed all the same.
	t.Run("older client, account not listed", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			stored(h, "root", "deploy")
			for n, want := range map[int]string{1: "deploy", 2: ""} {
				d := h.transferAs(n, "web-1", map[int]string{1: "deploy", 2: "root"}[n])
				d.MintAtPickup = false
				_, err := h.engine().Submit(t.Context(), st.PrincipalA, d)
				if want == "" {
					requireRefusal(t, err, ap.RefusalNameMismatch)
				} else {
					h.must(err)
				}
			}
		})
	})
}

func TestTransferCardNameAfterRename(t *testing.T) {
	// Each saves the keys under a name that belongs to the other server later.
	t.Run("names swapped by three cards", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.registerBoth()
			for i, c := range []struct {
				e    ap.ServerEntry
				name string
			}{{webServer, "tmp"}, {dbServer, "web-1"}, {webServer, "db-1"}} {
				e := c.e
				e.Name = c.name
				h.submit(h.enrollment(i+1, false, e))
				h.approve(i + 1)
				h.wantOutcome(i+1, ap.EnrollApplied, "")
			}
			h.submit(h.transfer(4))
			h.wantSource(4, 7, "db-1", "")
			if to := h.record(4).Payload.Plan.Transfer.Destination; to.KeyLabel != "web-1" {
				t.Fatalf("the destination's key is called %q", to.KeyLabel)
			}
		})
	})
	t.Run("renamed while open", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.registerBoth()
			h.submit(h.transfer(1))
			h.approve(1)
			renamed := webServer
			renamed.Name = "production"
			h.submit(h.enrollment(2, false, renamed))
			h.approve(2)
			if got, err := h.claim(1); err != nil || got.Claim == ap.ClaimSignatures {
				t.Fatalf("claim %+v, %v", got, err)
			}
		})
	})
	t.Run("the old account of a server", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.registerBoth()
			h.submit(h.enrollment(1, false, moved(webServer, "root")))
			h.approve(1)
			h.wantOutcome(1, ap.EnrollApplied, "")
			h.submit(h.transfer(2))
			h.wantSource(2, 7, "web-1", ap.KeyNotListed)
		})
	})
}

func TestOlderTransferEndsWhenKeysChange(t *testing.T) {
	const saysKeys = saysChanged + "the transfer keys changed after this request was made. Nothing was signed. Ask again."
	changes := map[string]func(h *listHarness){
		"another pair":         func(h *listHarness) { h.hold(webServer, "", 9) },
		"another pair, target": func(h *listHarness) { h.hold(dbServer, "", 9) },
		"gone":                 func(h *listHarness) { h.hold(webServer, "", 0) },
		"an account is known":  func(h *listHarness) { h.hold(dbServer, "deploy", 9) },
		"it is listed":         func(h *listHarness) { h.save(false, webServer) },
	}
	for name, change := range changes {
		t.Run(name+", at the tap", func(t *testing.T) {
			withList(t, false, nil, func(t *testing.T, h *listHarness) {
				h.registerBothAs("")
				got, done := h.frame(h.olderRequests()["transfer"])
				change(h)
				if tap := h.tapOlder(ap.VoteApprove); tap.Resolved || tap.Answer != lc.LegacyTapRefused {
					t.Fatalf("MUTATION-EFFECT older-transfer-tap-with-other-keys\ntap: %+v", tap)
				}
				h.must(<-done)
				if !strings.Contains(got.String(), saysKeys) || h.signer.calls != 0 {
					t.Fatalf("%s, %d signatures", got, h.signer.calls)
				}
			})
		})
		t.Run(name+", before signing", func(t *testing.T) {
			withList(t, false, nil, func(t *testing.T, h *listHarness) {
				h.registerBothAs("")
				h.service = h.withoutRuntime(func() { change(h) })
				if got := h.answered(h.olderRequests()["transfer"]); !strings.Contains(got, saysKeys) || h.signer.calls != 0 {
					t.Fatalf("MUTATION-EFFECT keys-older-transfer-allows-known-account\n%s, %d signatures", got, h.signer.calls)
				}
			})
		})
	}
	t.Run("the same pairs", func(t *testing.T) {
		withList(t, false, []ap.ServerEntry{newServer("app-1")}, func(t *testing.T, h *listHarness) {
			h.registerBothAs("")
			got, done := h.frame(h.olderRequests()["transfer"])
			if card := h.lastOlderCard(); !strings.Contains(card, `key registered as "web-1", for no account`) {
				t.Fatalf("card:\n%s", card)
			}
			h.hold(newServer("app-1"), "deploy", 9)
			h.tapOlder(ap.VoteApprove)
			h.must(<-done)
			if !strings.Contains(got.String(), `"status":"approved"`) || h.signer.calls != 2 {
				t.Fatalf("%s, %d signatures", got, h.signer.calls)
			}
		})
	})
	// An older client names no account, so it is refused once one is known.
	t.Run("an account is known on arrival", func(t *testing.T) {
		withList(t, false, []ap.ServerEntry{dbServer}, func(t *testing.T, h *listHarness) {
			h.registerBothAs("")
			checkRefused := func() {
				t.Helper()
				got, done := h.frame(h.olderRequests()["transfer"])
				select {
				case err := <-done:
					h.must(err)
					if !strings.Contains(got.String(), saysTooOld) {
						t.Fatalf("MUTATION-EFFECT keys-older-transfer-allows-known-account\n%s", got)
					}
				default:
					h.tapOlder(ap.VoteDeny)
					<-done
					t.Fatal("MUTATION-EFFECT keys-older-transfer-allows-known-account\nolder transfer reached a card while an account is known")
				}
			}
			checkRefused()
			h.save(false)
			h.hold(webServer, "root", 5)
			checkRefused()
		})
	})
}

// registrationAs asks to save the keys n for web-1's host key and that account.
func (h *listHarness) registrationAs(account, label string, n byte) registerXferKeyRequest {
	r := h.registration("asked", n)
	r.Account, r.Label = account, label
	return r
}

// approved sends an older request, approves its card, and returns the card.
func (h *listHarness) approved(request any) string {
	h.t.Helper()
	got, done := h.frame(request)
	select {
	case <-done:
		h.t.Fatalf("no card: %s", got)
	default:
	}
	card := h.lastOlderCard()
	h.tapOlder(ap.VoteApprove)
	h.must(<-done)
	if !strings.Contains(got.String(), `"status":"approved"`) {
		h.t.Fatal(got)
	}
	return card
}

func TestRegisterWithAccount(t *testing.T) {
	two := webServer
	two.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
	slices.Sort(two.Fingerprints)
	root := moved(newServer("web-1"), "root")
	root.Name = "web-root"
	entries := []ap.ServerEntry{two, root, dbServer}
	for _, on := range []bool{true, false} {
		withList(t, on, entries, func(t *testing.T, h *listHarness) {
			h.hold(webServer, "root", 1)
			h.hold(webServer, "deploy", 2)
			h.hold(two, "", 3)
			card := h.approved(h.registrationAs("deploy", "web-1", 9))
			for _, text := range []string{"Account: deploy", `Other transfer keys, registered earlier as "web-1" without an account, are deleted.`, "as deploy, run: ~/.sshgate-gate/gate genkeys"} {
				if !strings.Contains(card, text) {
					t.Errorf("the card doesn't say %q:\n%s", text, card)
				}
			}
			for _, fp := range two.Fingerprints {
				h.wantKeys(fp, "deploy", "web-1", 9)
				h.wantKeys(fp, "", "", 0)
			}
			h.wantKeys(webServer.Fingerprints[0], "root", "web-1", 1)
			rows := h.auditRows()
			if got := rows[len(rows)-1].Commands[0]; !strings.Contains(got, " account=deploy") || !strings.Contains(got, " deletes_without_account="+strings.Join(two.Fingerprints, ",")) {
				t.Errorf("audited as %s", got)
			}
			if card := h.approved(h.registrationAs("root", "web-root", 4)); !strings.Contains(strings.ReplaceAll(card, `"`, ""), "REPLACES the transfer keys of web-root") {
				t.Errorf("the card doesn't say whose keys go:\n%s", card)
			}
			h.wantKeys(webServer.Fingerprints[0], "root", "web-root", 4)
			h.wantKeys(webServer.Fingerprints[0], "deploy", "web-1", 9)
		})
	}
	t.Run("not listed", func(t *testing.T) {
		withList(t, true, bothServers, func(t *testing.T, h *listHarness) {
			if got := h.answered(h.registrationAs("root", "web-root", 9)); !strings.Contains(got, saysUnlisted) {
				t.Fatal(got)
			}
		})
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			h.approved(h.registrationAs("root", "web-root", 9))
			h.wantKeys(webServer.Fingerprints[0], "root", "web-root", 9)
			h.wantKeys(webServer.Fingerprints[0], "deploy", "", 0)
		})
	})
	t.Run("another name, checks off", func(t *testing.T) {
		withList(t, false, bothServers, func(t *testing.T, h *listHarness) {
			if card := h.approved(h.registrationAs("deploy", "scratch", 9)); !strings.Contains(card, "Your list has this server as web-1. The keys are saved under that name.") {
				t.Errorf("card:\n%s", card)
			}
			h.wantKeys(webServer.Fingerprints[0], "deploy", "web-1", 9)
		})
	})
	t.Run("an account that none can have", func(t *testing.T) {
		withList(t, false, nil, func(t *testing.T, h *listHarness) {
			if got := h.answered(h.registrationAs("ro ot", "web-1", 9)); !strings.Contains(got, "invalid account") {
				t.Fatal(got)
			}
		})
	})
}

func TestRegisterWithoutAccount(t *testing.T) {
	withList(t, false, []ap.ServerEntry{dbServer}, func(t *testing.T, h *listHarness) {
		if card := h.approved(h.registrationAs("", "web-1", 9)); !strings.Contains(card, "Account: not named by the request") || !strings.Contains(card, "as the account that ran the command, run: ") {
			t.Errorf("card:\n%s", card)
		}
		h.wantKeys(webServer.Fingerprints[0], "", "web-1", 9)
		if card := h.approved(h.registrationAs("", "web-1", 7)); !strings.Contains(card, `REPLACES the transfer keys of "web-1"`) {
			t.Errorf("card:\n%s", card)
		}
	})
	for name, known := range map[string]func(h *listHarness){
		"checks are on":     func(h *listHarness) { h.save(true, dbServer) },
		"listed":            func(h *listHarness) { h.save(false, webServer) },
		"an account's pair": func(h *listHarness) { h.hold(webServer, "root", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			withList(t, false, nil, func(t *testing.T, h *listHarness) {
				known(h)
				if got := h.answered(h.registrationAs("", "web-1", 9)); !strings.Contains(got, saysTooOld) {
					t.Fatal(got)
				}
				h.wantKeys(webServer.Fingerprints[0], "", "", 0)
			})
			withList(t, false, nil, func(t *testing.T, h *listHarness) {
				h.service = h.withoutRuntime(func() { known(h) })
				if got := h.answered(h.registrationAs("", "web-1", 9)); !strings.Contains(got, saysChanged) {
					t.Fatalf("after the card: %s", got)
				}
				h.wantKeys(webServer.Fingerprints[0], "", "", 0)
			})
		})
	}
}

// Each thing that the card of a registration says ends it when it changes, at
// the tap and before the keys are saved.
func TestRegisterOvertaken(t *testing.T) {
	two := webServer
	two.Fingerprints = []string{legacyFingerprint("web-1"), legacyFingerprint("web-1b")}
	slices.Sort(two.Fingerprints)
	renamed := webServer
	renamed.Name = "production"
	for name, change := range map[string]func(h *listHarness){
		"the host keys":              func(h *listHarness) { h.save(false, two) },
		"the name":                   func(h *listHarness) { h.save(false, renamed) },
		"the pair that is replaced":  func(h *listHarness) { h.hold(webServer, "deploy", 4) },
		"it is there no more":        func(h *listHarness) { h.hold(webServer, "deploy", 0) },
		"a pair goes":                func(h *listHarness) { h.hold(webServer, "", 4) },
		"the list refuses it by now": func(h *listHarness) { h.save(true, dbServer) },
	} {
		t.Run(name, func(t *testing.T) {
			withList(t, false, []ap.ServerEntry{webServer}, func(t *testing.T, h *listHarness) {
				h.hold(webServer, "deploy", 2)
				got, done := h.frame(h.registrationAs("deploy", "web-1", 9))
				change(h)
				if tap := h.tapOlder(ap.VoteApprove); tap.Resolved || tap.Answer != lc.LegacyTapRefused {
					t.Fatalf("tap: %+v", tap)
				}
				h.must(<-done)
				if !strings.Contains(got.String(), saysChanged) {
					t.Fatal(got)
				}
			})
			withList(t, false, []ap.ServerEntry{webServer}, func(t *testing.T, h *listHarness) {
				h.hold(webServer, "deploy", 2)
				h.service = h.withoutRuntime(func() { change(h) })
				if got := h.answered(h.registrationAs("deploy", "web-1", 9)); !strings.Contains(got, saysChanged) {
					t.Fatal(got)
				}
			})
		})
	}
	// What the card doesn't say may change.
	withList(t, false, []ap.ServerEntry{webServer}, func(t *testing.T, h *listHarness) {
		got, done := h.frame(h.registrationAs("deploy", "web-1", 9))
		h.hold(webServer, "root", 4)
		h.save(false, webServer, dbServer)
		h.tapOlder(ap.VoteApprove)
		h.must(<-done)
		if !strings.Contains(got.String(), `"status":"approved"`) {
			t.Fatal(got)
		}
	})
}
