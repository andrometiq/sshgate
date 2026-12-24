package signerkit

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func enrollCard(t *testing.T, l *ServerList, turnOn bool, entries ...ap.ServerEntry) ap.EnrollServers {
	t.Helper()
	req := ap.EnrollServers{TurnOn: turnOn}
	for _, e := range entries {
		req.Servers = append(req.Servers, ap.EnrollServer{ServerEntry: e})
	}
	list, err := l.List()
	if err != nil {
		t.Fatal(err)
	}
	card, _, err := serverlist.Enroll(list, req, l.keys.keys(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return card
}

func mustEnroll(t *testing.T, l *ServerList, hash, by string, at time.Time, card ap.EnrollServers) {
	t.Helper()
	if done, err := l.Enroll(card, hash, by, at); err != nil || !done.Applied {
		t.Fatalf("enroll: %+v, %v", done, err)
	}
}

// The file is what the spec shows, byte by byte in meaning, and an entry that
// an enrollment leaves alone keeps who enrolled it.
func TestServerListFileRoundTrip(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server-list.json")
	l := LoadServerList(path, nil)
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	mustEnroll(t, l, first, "telegram:1", at, enrollCard(t, l, true, webServer))
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	compact := strings.Join(strings.Fields(string(data)), "")
	want := `{"version":1,"on":true,"last":{"plan_hash":"` + first + `","by":"telegram:1","at":"2026-01-02T03:04:05Z"},` +
		`"servers":[{"name":"web-1","account":"deploy","read_only":false,"host":"web-1.example.net","port":22,` +
		`"fingerprints":["` + legacyFingerprint("web-1") + `"],"enrolled_by":"telegram:1","enrolled_at":"2026-01-02T03:04:05Z"}]}`
	if compact != want {
		t.Fatalf("file:\n%s\nwant:\n%s", compact, want)
	}

	moved := webServer
	moved.Host = "198.51.100.4"
	mustEnroll(t, l, second, "telegram:2", at.Add(time.Hour), enrollCard(t, l, false, dbServer))
	again := LoadServerList(path, nil)
	if err := again.Unusable(); err != nil {
		t.Fatal(err)
	}
	if hash, by := again.Last(); hash != second || by != "telegram:2" {
		t.Fatalf("last: %s by %s", hash, by)
	}
	for name, want := range map[string]string{"web-1": "telegram:1", "db-1": "telegram:2"} {
		if by, _ := again.Enrolled(name); by != want {
			t.Errorf("%s enrolled by %q, want %q", name, by, want)
		}
	}
	mustEnroll(t, again, first, "telegram:3", at, enrollCard(t, again, false, moved))
	if by, _ := again.Enrolled("web-1"); by != "telegram:3" {
		t.Errorf("a changed entry is still enrolled by %q", by)
	}

	if err := again.Remove(moved, "telegram:4", at); err != nil {
		t.Fatal(err)
	}
	last := LoadServerList(path, nil)
	if hash, by := last.Last(); hash != "" || by != "telegram:4" {
		t.Fatalf("last after a removal: %q by %q", hash, by)
	}
	if list, err := last.List(); err != nil || !list.On || len(list.Entries) != 1 || list.Entries[0].Name != "db-1" {
		t.Fatalf("%+v, %v", list, err)
	}
	if !reflect.DeepEqual(last.listed, again.listed) {
		t.Fatalf("read %+v, wrote %+v", last.listed, again.listed)
	}
}

func TestServerListRefusesBadFile(t *testing.T) {
	t.Parallel()
	good := `{"version":1,"on":true,"last":{"plan_hash":"","by":"telegram:1","at":"2026-01-02T03:04:05Z"},"servers":[` +
		`{"name":"web-1","account":"deploy","read_only":false,"host":"h","port":22,"fingerprints":["` + legacyFingerprint("web-1") + `"],"enrolled_by":"telegram:1","enrolled_at":"2026-01-02T03:04:05Z"}]}`
	text := func(old, new string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			data := strings.Replace(good, old, new, 1)
			if old != "" && data == good {
				t.Fatalf("%q isn't in the file", old)
			}
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		put func(t *testing.T, path string)
		ok  bool
	}{
		"good":            {text("", ""), true},
		"version 0":       {text(`"version":1,`, ``), false},
		"version 2":       {text(`"version":1`, `"version":2`), false},
		"no on":           {text(`"on":true,`, ``), false},
		"unknown field":   {text(`"on":true`, `"on":true,"off":false`), false},
		"unknown inside":  {text(`"port":22`, `"port":22,"key":"x"`), false},
		"something after": {text(`}]}`, `}]} {}`), false},
		"cut short":       {text(`}]}`, `}]`), false},
		"empty":           {text(good, ``), false},
		"bad entry":       {text(`"port":22`, `"port":0`), false},
		"bad fingerprint": {text(`SHA256:`, `MD5:`), false},
		"no enroller":     {text(`"enrolled_by":"telegram:1"`, `"enrolled_by":""`), false},
		"no time":         {text(`,"enrolled_at":"2026-01-02T03:04:05Z"`, ``), false},
		"bad plan hash":   {text(`"plan_hash":""`, `"plan_hash":"x"`), false},
		"bad operator":    {text(`"by":"telegram:1"`, `"by":"a b"`), false},
		"group can read": {func(t *testing.T, path string) {
			text("", "")(t, path)
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}, false},
		"link": {func(t *testing.T, path string) {
			text("", "")(t, path+".real")
			if err := os.Symlink(path+".real", path); err != nil {
				t.Fatal(err)
			}
		}, false},
		"dangling link": {func(t *testing.T, path string) {
			if err := os.Symlink(path+".gone", path); err != nil {
				t.Fatal(err)
			}
		}, false},
		"folder": {func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, false},
		"too large": {func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(good+strings.Repeat(" ", maxServerListBytes)), 0o600); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "server-list.json")
			c.put(t, path)
			l := LoadServerList(path, nil)
			list, err := l.List()
			if c.ok {
				if err != nil || !list.On || len(list.Entries) != 1 {
					t.Fatalf("%+v, %v, %v", list, err, l.Unusable())
				}
				return
			}
			requireRefusal(t, err, ap.RefusalListUnusable)
			if l.Unusable() == nil {
				t.Fatal("nothing says why")
			}
			signed := false
			requireRefusal(t, l.While(nil, nil, func() error { signed = true; return nil }), ap.RefusalListUnusable)
			if signed {
				t.Fatal("signed with an unusable list")
			}
		})
	}
}

// The longest list that the rules allow must load again.
func TestLongestServerListLoads(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server-list.json")
	l := LoadServerList(path, nil)
	entries := make([]listedServer, serverlist.MaxEntries)
	for i := range entries {
		e := ap.ServerEntry{
			Name:    fmt.Sprintf("%0*d", ap.MaxServerNameBytes, i),
			Account: strings.Repeat("a", ap.MaxUserBytes), Host: strings.Repeat("h", ap.MaxHostBytes), Port: 65535,
		}
		for k := range ap.MaxServerKeys {
			var raw [32]byte
			copy(raw[:], fmt.Sprintf("%05d-%02d", i, k))
			e.Fingerprints = append(e.Fingerprints, "SHA256:"+base64.RawStdEncoding.EncodeToString(raw[:]))
		}
		slices.Sort(e.Fingerprints)
		entries[i] = listedServer{ServerEntry: e, EnrolledBy: strings.Repeat("a", 64), EnrolledAt: st.T0}
	}
	if err := l.saveLocked(true, listChange{By: "telegram:1"}, entries); err != nil {
		t.Fatal(err)
	}
	l.Reload()
	if list, err := l.List(); err != nil || len(list.Entries) != serverlist.MaxEntries {
		t.Fatalf("%d entries, %v, %v", len(list.Entries), err, l.Unusable())
	}
}

func TestMissingListIsOff(t *testing.T) {
	t.Parallel()
	l := LoadServerList(filepath.Join(t.TempDir(), "server-list.json"), nil)
	list, err := l.List()
	if err != nil || list.On || len(list.Entries) != 0 {
		t.Fatalf("%+v, %v", list, err)
	}
	signed := false
	if err := l.While(nil, []serverlist.Target{{Name: "any"}}, func() error { signed = true; return nil }); err != nil || !signed {
		t.Fatalf("signed %v, %v", signed, err)
	}
	// A request that was checked against a list that is gone doesn't hold.
	requireRefusal(t, l.Holds(&ap.ServerCheck{}, nil), ap.RefusalListChanged)
}

// A failure before the rename changes nothing: not the file, not the list in
// force.
func TestFailedListWriteKeepsOldList(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "server-list.json")
	l := LoadServerList(path, nil)
	hash := strings.Repeat("a", 64)
	mustEnroll(t, l, hash, "telegram:1", st.T0, enrollCard(t, l, true, webServer))
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	card := enrollCard(t, l, false, dbServer)
	l.write = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	done, err := l.Enroll(card, strings.Repeat("b", 64), "telegram:2", st.T0)
	if err != nil || done.Applied || done.Reason != ap.EnrollWriteFailed {
		t.Fatalf("%+v, %v", done, err)
	}
	err = l.Remove(webServer, "telegram:2", st.T0)
	var coded *ap.CodeError
	if err == nil || errors.As(err, &coded) {
		t.Fatalf("removal: %v, want a plain error", err)
	}
	after, _ := os.ReadFile(path)
	list, err := l.List()
	if last, by := l.Last(); err != nil || string(after) != string(before) || len(list.Entries) != 1 || last != hash || by != "telegram:1" {
		t.Fatalf("list %+v, last %s by %s, %v", list, last, by, err)
	}
}

// What atomicWrite reports after the rename has a type of its own.
func TestAtomicWriteTellsUncertainFailures(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root opens every folder")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	// Without the read bit the folder takes a new file but can't be synced.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	var uncertain *uncertainWriteError
	if err := atomicWrite(path, []byte("new"), 0o600); !errors.As(err, &uncertain) {
		t.Fatalf("after the rename: %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
		t.Fatalf("%q, %v", data, err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(path, []byte("newer"), 0o600); err == nil || errors.As(err, &uncertain) {
		t.Fatalf("before the rename: %v", err)
	}
}

func TestXferRegistryFailureKeepsMemory(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "xfer-registry.json")
	r, err := LoadXferRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	box, id := keyPair(1)
	if err := r.Register("fp-1", "web-1", box, id); err != nil {
		t.Fatal(err)
	}
	box2, id2 := keyPair(2)
	change := func() error {
		return saveKeys(r, map[serverlist.XferSlot]serverlist.XferKeys{
			{Fingerprint: "fp-1"}: {}, {Fingerprint: "fp-2"}: {Label: "web-2", BoxPub: box2, IDPub: id2},
			{Fingerprint: "fp-2", Account: "deploy"}: {Label: "web-2", BoxPub: box2, IDPub: id2},
		})
	}
	has := func(r *XferRegistry, fp string) bool {
		_, ok := r.keys()(fp, "")
		if _, account := r.keys()(fp, "deploy"); fp == "fp-2" && account != ok {
			t.Fatal("only one of the two lists was saved")
		}
		return ok
	}

	r.write = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
	if err := change(); err == nil {
		t.Fatal("the failure is hidden")
	}
	if err := r.Register("fp-2", "web-2", box2, id2); err == nil {
		t.Fatal("the failure of Register is hidden")
	}
	if !has(r, "fp-1") || has(r, "fp-2") {
		t.Fatal("MUTATION-EFFECT keys-register-all-mutates-on-fail\nkeys that were not saved are in use")
	}
	// After the rename the new file is in place, so the new keys are in use.
	r.write = func(path string, data []byte, mode os.FileMode) error {
		if err := atomicWrite(path, data, mode); err != nil {
			return err
		}
		return &uncertainWriteError{errors.New("injected")}
	}
	if err := change(); err == nil {
		t.Fatal("the uncertain write is hidden")
	}
	saved, err := LoadXferRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []*XferRegistry{r, saved} {
		if has(r, "fp-1") || !has(r, "fp-2") {
			t.Fatal("memory and file differ")
		}
	}
	r.write = nil
	good := serverlist.XferKeys{Label: "x", BoxPub: box, IDPub: id}
	bad := map[serverlist.XferSlot]serverlist.XferKeys{{Fingerprint: "fp-3"}: good, {}: good}
	if err := saveKeys(r, bad); err == nil || has(r, "fp-3") {
		t.Fatalf("a bad entry was saved in part: %v", err)
	}
}

// The last look at the keys in use and the write are one step: no other write
// can come in between, and what the look refuses changes nothing.
func TestXferRegistryLooksAndWritesInOneStep(t *testing.T) {
	t.Parallel()
	r, err := LoadXferRegistry(filepath.Join(t.TempDir(), "xfer-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	box, id := keyPair(1)
	slot := serverlist.XferSlot{Fingerprint: "fp-1", Account: "deploy"}
	var answer error
	look := func() (map[serverlist.XferSlot]serverlist.XferKeys, error) {
		if _, ok := r.keysLocked("fp-1", "deploy"); ok {
			t.Error("the keys are in use already")
		}
		if r.mu.TryLock() {
			r.mu.Unlock()
			t.Error("another write could come in here")
		}
		return map[serverlist.XferSlot]serverlist.XferKeys{slot: {Label: "web-1", BoxPub: box, IDPub: id}}, answer
	}
	answer = ap.RefuseListChanged()
	if err := r.change(look); !errors.Is(err, answer) {
		t.Fatalf("refused with %v", err)
	}
	answer = nil
	if err := r.change(look); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.keys()("fp-1", "deploy"); got.BoxPub != box {
		t.Fatalf("keys %+v", got)
	}
}

// Readers, signers and changes at once. Whoever signs in While sees one list
// from the check to the signature. Run with -race.
func TestServerListConcurrentUse(t *testing.T) {
	t.Parallel()
	registry, err := LoadXferRegistry(filepath.Join(t.TempDir(), "xfer-registry.json"))
	if err != nil {
		t.Fatal(err)
	}
	l := LoadServerList(filepath.Join(t.TempDir(), "server-list.json"), registry)
	hash := strings.Repeat("a", 64)
	mustEnroll(t, l, hash, "telegram:1", st.T0, enrollCard(t, l, true, webServer))
	target := []serverlist.Target{{Name: "web-1", Account: "deploy", Fingerprint: legacyFingerprint("web-1")}}
	list, _ := l.List()
	check, err := serverlist.Lookup(list, target)
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = l.While(check, target, func() error {
					if len(l.listed) == 0 {
						t.Error("signed for a server that is gone")
					}
					return nil
				})
				_, _ = l.List()
				l.Last()
				l.Enrolled("web-1")
				_ = l.Unusable()
			}
		})
	}
	for i := range 50 {
		if err := l.Remove(webServer, "telegram:1", st.T0); err != nil {
			t.Error(err)
		}
		card := enrollCard(t, l, false, webServer)
		card.Servers[0].BoxPub, card.Servers[0].IDPub = keyPair(byte(i%5 + 1))
		current, _ := l.List()
		card, _, err := serverlist.Enroll(current, card, registry.keys(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		mustEnroll(t, l, hash, "telegram:1", st.T0, card)
		if i%10 == 0 {
			l.Reload()
		}
	}
	close(stop)
	readers.Wait()
}

// A nil *ServerList must not look like a list to the engine.
func TestSignerWithoutListHasNoServers(t *testing.T) {
	t.Parallel()
	key, _ := goldenSignerKey()
	audit, err := OpenAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	service, err := New(Config{Signer: key, Audit: audit})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	if servers := service.ApprovalServers(); servers != lc.Servers(nil) {
		t.Fatalf("%#v", servers)
	}
}
