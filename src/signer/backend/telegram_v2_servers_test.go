package backend

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	lc "github.com/karthikeyan5/sshgate/pkg/signerkit/lifecycle"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

func serverKey(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func listedServer(name string) ap.ServerEntry {
	return ap.ServerEntry{Name: name, Account: "deploy", Host: "203.0.113.7", Port: 22, Fingerprints: []string{serverKey(name)}}
}

type serversFixture struct {
	*callbackFixture
	list  *signerkit.ServerList
	path  string
	audit *commandAudit
	full  *atomic.Bool // no outcome of an enrollment can be saved
}

// fullStore is a store whose disk is full once an enrollment has an outcome.
type fullStore struct {
	lc.MemStore
	full atomic.Bool
}

func (s *fullStore) Commit(key string, rec ap.R1) error {
	if s.full.Load() && rec.Header.Enrollment != nil {
		return errors.New("no space left on device")
	}
	return s.MemStore.Commit(key, rec)
}

// newServersFixture is a bot whose engine keeps the list that is saved in a
// file, sorted by name.
func newServersFixture(t *testing.T, on bool, entries ...ap.ServerEntry) *serversFixture {
	t.Helper()
	f := &serversFixture{callbackFixture: newCallbackFixture(t), path: filepath.Join(t.TempDir(), "server-list.json"), audit: &commandAudit{}}
	f.write(t, on, entries...)
	f.list = signerkit.LoadServerList(f.path, nil)
	store := &fullStore{}
	f.store, f.full = &store.MemStore, &store.full
	engine, err := lc.New(lc.Config{
		Store: store, Clock: f.clock, Freezer: approvalTestFreezer{}, SnapshotBuilder: approvalTestSnapshotter{},
		Notifier: f.backend, LegacyService: f.runtime.legacy, Servers: f.list,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close() })
	f.engine, f.runtime.engine, f.backend.CommandAudit = engine, engine, f.audit
	return f
}

func (f *serversFixture) write(t *testing.T, on bool, entries ...ap.ServerEntry) {
	t.Helper()
	servers := []map[string]any{}
	for _, e := range entries {
		servers = append(servers, map[string]any{
			"name": e.Name, "account": e.Account, "read_only": e.ReadOnly, "host": e.Host, "port": e.Port,
			"fingerprints": e.Fingerprints, "enrolled_by": "telegram:7", "enrolled_at": "2026-01-02T03:04:05Z",
		})
	}
	data, err := json.Marshal(map[string]any{"version": 1, "on": on, "last": map[string]any{"plan_hash": "", "by": "telegram:7", "at": "2026-01-02T03:04:05Z"}, "servers": servers})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// command sends text and returns what the bot answers.
func (f *serversFixture) command(t *testing.T, text string) []string {
	t.Helper()
	f.sent(t)
	f.api.reset()
	f.backend.dispatch(commandUpdate(1, text))
	var out []string
	for _, call := range f.sent(t) {
		if call.form.Get("chat_id") != "42" {
			t.Fatalf("sent to chat %s", call.form.Get("chat_id"))
		}
		out = append(out, call.form.Get("text"))
	}
	return out
}

// removeButton is a tap on the button of the last /servers <name>.
func (f *serversFixture) removeButton(t *testing.T) *tgbotapi.CallbackQuery {
	t.Helper()
	calls := f.sent(t)
	markup := calls[len(calls)-1].form.Get("reply_markup")
	start := strings.Index(markup, removeServerPrefix)
	if start < 0 {
		t.Fatalf("no button: %s", markup)
	}
	data, _, _ := strings.Cut(markup[start:], `"`)
	return &tgbotapi.CallbackQuery{ID: "remove", From: &tgbotapi.User{ID: 42}, Message: &tgbotapi.Message{MessageID: 7, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}}, Data: data}
}

// enroll sends an enrollment of web-1 that turns the rule on, and returns a tap
// on its card. The test's freezer makes the card for an empty list.
func (f *serversFixture) enroll(t *testing.T) *tgbotapi.CallbackQuery {
	t.Helper()
	if _, err := f.engine.Submit(t.Context(), st.PrincipalA, st.EnrollDraft(st.ID(1), f.clock.Wall(), true, "web-1")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- f.engine.Run(context.Background()) }()
	t.Cleanup(func() { f.engine.Close(); <-done })
	synctest.Wait()
	return f.card(t)
}

func (f *serversFixture) names(t *testing.T) string {
	t.Helper()
	list, err := f.list.List()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range list.Entries {
		names = append(names, e.Name)
	}
	return strings.Join(names, " ")
}

// The approval and the list are saved, only the outcome isn't. Whoever tapped must
// not read that the approval didn't count.
func TestEnrollTapWithoutOutcome(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newServersFixture(t, false)
		cb := f.enroll(t)
		f.full.Store(true)
		if got := f.tap(t, cb); !slices.Equal(got, []string{"approved, outcome not known yet"}) {
			t.Fatalf("answers %q", got)
		}
		if d := f.record(t).Header.Decision; d == nil || d.Status != ap.ApprovalApproved || f.record(t).Header.Enrollment != nil || f.names(t) != "web-1" {
			t.Fatalf("decision %+v, list %q", d, f.names(t))
		}
		// Until the signer has recovered, no answer denies that it was recorded.
		if got := f.tap(t, cb); !slices.Equal(got, []string{"signer recovering — tap again"}) {
			t.Fatalf("answers to another tap %q", got)
		}
	})
}

// Nobody can approve an enrollment while the list can't be read, and the answer
// says where the cause is. Another tap would not help. A denial counts.
func TestEnrollTapWhileListUnusable(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newServersFixture(t, false)
		cb := f.enroll(t)
		if err := os.WriteFile(f.path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.list.Reload()
		if got := f.tap(t, cb); !slices.Equal(got, []string{"not recorded: the signer can't read its server list, see /servers"}) {
			t.Fatalf("answers %q", got)
		}
		if d := f.record(t).Header.Decision; d != nil {
			t.Fatalf("decision %+v", d)
		}
		cb.Data = strings.Replace(cb.Data, "v:a:", "v:d:", 1)
		if got := f.tap(t, cb); !slices.Equal(got, []string{"denied"}) {
			t.Fatalf("answers to Deny %q", got)
		}
	})
}

func TestServersCommandGate(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"/servers", "/servers web-1"} {
		for reason, change := range map[string]func(*TelegramBackend, *tgbotapi.Message){
			"wrong_user":  func(_ *TelegramBackend, m *tgbotapi.Message) { m.From.ID, m.Chat.ID = 99, 99 },
			"not_private": func(_ *TelegramBackend, m *tgbotapi.Message) { m.Chat = &tgbotapi.Chat{ID: -100, Type: "group"} },
			"forwarded":   func(_ *TelegramBackend, m *tgbotapi.Message) { m.ForwardDate = 1 },
			"redelivered": func(b *TelegramBackend, _ *tgbotapi.Message) { b.commandDrain = true },
		} {
			f := newServersFixture(t, true, listedServer("web-1"))
			u := commandUpdate(1, command)
			change(f.backend, u.Message)
			f.backend.dispatch(u)
			for _, reply := range f.sent(t) {
				if text := reply.form.Get("text"); text != "command refused: "+reason || reply.form.Get("reply_markup") != "" {
					t.Errorf("%s, %s: %q", command, reason, text)
				}
			}
		}
	}

	// The button passes the same checks as the command.
	for reason, change := range map[string]func(*serversFixture, *tgbotapi.CallbackQuery){
		"wrong user": func(_ *serversFixture, cb *tgbotapi.CallbackQuery) { cb.From.ID = 99 },
		"no user":    func(_ *serversFixture, cb *tgbotapi.CallbackQuery) { cb.From = nil },
		"group": func(_ *serversFixture, cb *tgbotapi.CallbackQuery) {
			cb.Message.Chat = &tgbotapi.Chat{ID: -100, Type: "group"}
		},
		"no message": func(_ *serversFixture, cb *tgbotapi.CallbackQuery) { cb.Message = nil },
		"no linked chat": func(f *serversFixture, _ *tgbotapi.CallbackQuery) {
			if err := f.backend.chatStore.Save(-100); err != nil {
				panic(err)
			}
		},
		"challenge": func(_ *serversFixture, cb *tgbotapi.CallbackQuery) { cb.Data = cb.Data[:len(cb.Data)-1] + "x" },
		"long":      func(_ *serversFixture, cb *tgbotapi.CallbackQuery) { cb.Data += strings.Repeat("a", 64) },
		"cut":       func(_ *serversFixture, cb *tgbotapi.CallbackQuery) { cb.Data = removeServerPrefix },
	} {
		t.Run(reason, func(t *testing.T) {
			f := newServersFixture(t, true, listedServer("web-1"))
			f.command(t, "/servers web-1")
			cb := f.removeButton(t)
			original := *cb
			if original.Data[len(original.Data)-1] == 'x' {
				original.Data = original.Data[:len(original.Data)-1] + "y"
				cb.Data = original.Data
			}
			change(f, cb)
			if answers := f.tap(t, cb); len(answers) > 1 || len(answers) == 1 && strings.HasPrefix(answers[0], "Removed") {
				if reason == "group" {
					t.Fatalf("MUTATION-EFFECT telegram-remove-allows-group\nanswers %q", answers)
				}
				t.Fatalf("answers %q", answers)
			}
			if f.names(t) != "web-1" {
				t.Fatal("the server is gone")
			}
		})
	}
}

func TestServersListParts(t *testing.T) {
	t.Parallel()
	readOnly := listedServer("web-1")
	readOnly.ReadOnly = true
	six := listedServer("v6")
	six.Host, six.Port, six.Account = "2001:db8::1", 2222, "it(ops)"
	f := newServersFixture(t, true, six, readOnly)
	want := "Server names are checked. On the list: 2.\n\n" +
		`v6 · "it(ops)"@[2001:db8::1]:2222` + "\nweb-1 · deploy@203.0.113.7:22 · read-only"
	if got := f.command(t, "/servers"); len(got) != 1 || got[0] != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}

	off := newServersFixture(t, false)
	if got := off.command(t, "/servers"); len(got) != 1 || !strings.Contains(got[0], "NOT checked") || !strings.Contains(got[0], "empty") {
		t.Fatalf("off: %q", got)
	}

	var many []ap.ServerEntry
	for i := range serverlist.MaxEntries {
		e := listedServer(fmt.Sprintf("%0*d", ap.MaxServerNameBytes, i))
		e.Account, e.Host = strings.Repeat("a", 32), strings.Repeat("h", 100)
		many = append(many, e)
	}
	long := newServersFixture(t, true, many...)
	parts := long.command(t, "/servers")
	if len(parts) != snapshotPartsMax {
		t.Fatalf("%d messages", len(parts))
	}
	shown := 0
	for _, part := range parts {
		if len(part) >= 4096 {
			t.Fatalf("a part of %d bytes", len(part))
		}
		shown += strings.Count(part, " · deploy") + strings.Count(part, " · aaaa")
	}
	if last := parts[len(parts)-1]; !strings.HasSuffix(last, fmt.Sprintf("and %d more", len(many)-shown)) || shown == 0 {
		t.Fatalf("%d of %d shown, and the end says %q", shown, len(many), last[max(0, len(last)-60):])
	}
}

func TestServersOne(t *testing.T) {
	t.Parallel()
	two := listedServer("web-1")
	two.Fingerprints = append(two.Fingerprints, serverKey("second"))
	slices.Sort(two.Fingerprints)
	f := newServersFixture(t, true, two)
	got := f.command(t, "/servers WEB-1")
	if len(got) != 1 {
		t.Fatalf("got %q", got)
	}
	for _, want := range append([]string{
		"web-1 · deploy@203.0.113.7:22", "Enrolled by telegram:7 at 2026-01-02 03:04:05 UTC.",
		"Its open requests and grants end. It gets no more signatures, except to remove its gate, and no more read leases. If you enroll it again, the card says NEW, not DIFFERENT HOST KEY: check its host keys.",
	}, two.Fingerprints...) {
		if !strings.Contains(got[0], want) {
			t.Errorf("%q isn't in:\n%s", want, got[0])
		}
	}
	if markup := f.sent(t)[0].form.Get("reply_markup"); !strings.Contains(markup, `"Remove web-1"`) || strings.Count(markup, "callback_data") != 1 {
		t.Fatalf("buttons %s", markup)
	}
	for command, want := range map[string]string{
		"/servers db-1":     "db-1 is not on the list — send /servers to see it",
		"/servers web-1 db": serversUsage,
	} {
		if got := f.command(t, command); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %q", command, got)
		}
	}
	if err := os.WriteFile(f.path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.list.Reload()
	if got := f.command(t, "/servers"); len(got) != 1 || !strings.Contains(got[0], "signs nothing: unexpected EOF") {
		t.Fatalf("a damaged list: %q", got)
	}
	none := newCallbackFixture(t)
	none.backend.dispatch(commandUpdate(1, "/servers"))
	if sent := none.sent(t); len(sent) != 1 || !strings.Contains(sent[0].form.Get("text"), "keeps no server list") {
		t.Fatalf("a signer without a list: %+v", sent)
	}
}

// A signature without an account is good for every account of the machine. So the
// question names the ones that stay on the list, and while the signer checks no
// names it promises no end at all.
func TestServersRemovalQuestion(t *testing.T) {
	t.Parallel()
	root := listedServer("web-1-root")
	root.Account, root.Fingerprints = "root", listedServer("web-1").Fingerprints
	const (
		ends    = "Remove it? Its open requests and grants end. It gets no more signatures, except to remove its gate, and no more read leases."
		nothing = "Remove it? Server names are not checked, so its requests and grants stay, and it still gets signatures. It gets no more read leases."
		shared  = " Note: the same machine stays on the list as web-1-root, so signatures that name no account still work for web-1 until its gate is removed."
		again   = " If you enroll it again, the card says NEW"
	)
	for _, c := range []struct {
		on      bool
		entries []ap.ServerEntry
		want    string
	}{
		{true, []ap.ServerEntry{listedServer("db-1"), listedServer("web-1")}, ends + again},
		{true, []ap.ServerEntry{listedServer("db-1"), listedServer("web-1"), root}, ends + shared + again},
		{false, []ap.ServerEntry{listedServer("db-1"), listedServer("web-1")}, nothing + again},
		{false, []ap.ServerEntry{listedServer("db-1"), listedServer("web-1"), root}, nothing + shared + again},
	} {
		f := newServersFixture(t, c.on, c.entries...)
		if got := f.command(t, "/servers web-1"); len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("on %v, %d listed: %q\nwant %q", c.on, len(c.entries), got, c.want)
		}
	}
}

func TestServersRemoveOnce(t *testing.T) {
	t.Parallel()
	f := newServersFixture(t, true, listedServer("db-1"), listedServer("web-1"))
	// The test's freezer gives requests no check, so the rule ends this one.
	if _, err := f.engine.Submit(t.Context(), st.PrincipalA, pendingDraft(1)); err != nil {
		t.Fatal(err)
	}
	f.command(t, "/servers web-1")
	cb := f.removeButton(t)
	want := "Removed web-1. 1 open approval ended. Signatures already handed out stop working by " + st.T0.Add(330*time.Second).UTC().Format("15:04:05") + " UTC (at most 330 s)."
	if got := f.tap(t, cb); len(got) != 1 || got[0] != want {
		t.Fatalf("answers %q, want %q", got, want)
	}
	edits := f.calls("editMessageText")
	if len(edits) != 1 || edits[0].form.Get("text") != want || strings.Contains(edits[0].form.Get("reply_markup"), "callback_data") {
		t.Fatalf("edits %+v", edits)
	}
	if f.names(t) != "db-1" {
		t.Fatalf("list %s", f.names(t))
	}
	if len(f.audit.events) != 1 {
		t.Fatalf("audit %+v", f.audit.events)
	}
	row := f.audit.events[0]
	if row.Status != "approval-server_removed{web-1}" || row.ApprovedBy != "telegram:42" || !slices.Equal(row.Commands, []string{"account deploy"}) ||
		!slices.Equal(row.Servers, listedServer("web-1").Fingerprints) || row.Approval.Transition != "server_removed{web-1}" || row.Approval.DecidedBy != "telegram:42" {
		t.Fatalf("row %+v, %+v", row, row.Approval)
	}
	// The server is enrolled again: the spent button must not remove that one.
	f.write(t, true, listedServer("db-1"), listedServer("web-1"))
	f.list.Reload()
	if got := f.tap(t, cb); len(got) != 1 || got[0] != lc.ErrSnapshotExpired.Error() || f.names(t) != "db-1 web-1" {
		t.Fatalf("second tap: %q, list %s", got, f.names(t))
	}

	// A removal stands although its row can't be written.
	f.audit.fail = true
	f.command(t, "/servers web-1")
	if got := f.tap(t, f.removeButton(t)); len(got) != 1 || !strings.HasPrefix(got[0], "Removed web-1.") || f.names(t) != "db-1" {
		t.Fatalf("without audit: %q, list %s", got, f.names(t))
	}
}

func TestServersRemoveChangedEntry(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(e *ap.ServerEntry){
		"account":  func(e *ap.ServerEntry) { e.Account = "root" },
		"address":  func(e *ap.ServerEntry) { e.Host = "203.0.113.8" },
		"host key": func(e *ap.ServerEntry) { e.Fingerprints = []string{serverKey("other")} },
		"writes":   func(e *ap.ServerEntry) { e.ReadOnly = true },
	} {
		f := newServersFixture(t, true, listedServer("web-1"))
		f.command(t, "/servers web-1")
		cb := f.removeButton(t)
		now := listedServer("web-1")
		change(&now)
		f.write(t, true, now)
		f.list.Reload()
		if got := f.tap(t, cb); len(got) != 1 || got[0] != "the list changed — send the command again" {
			t.Fatalf("%s: %q", name, got)
		}
		if f.names(t) != "web-1" || !slices.Equal(transitions(f.audit), []string{"servers_refused{changed}"}) {
			t.Fatalf("%s: list %s, audit %v", name, f.names(t), transitions(f.audit))
		}
	}
}

func TestServersRemoveWhileRecovering(t *testing.T) {
	t.Parallel()
	f := newServersFixture(t, true, listedServer("web-1"))
	f.command(t, "/servers web-1")
	cb := f.removeButton(t)
	f.engine.Close()
	if got := f.tap(t, cb); len(got) != 1 || got[0] != "signer recovering — try again" || f.names(t) != "web-1" {
		t.Fatalf("answers %q, list %s", got, f.names(t))
	}
	f.runtime.currentErr = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
	for _, command := range []string{"/servers", "/servers web-1"} {
		if got := f.command(t, command); len(got) != 1 || got[0] != "signer recovering — try again" {
			t.Fatalf("%s: %q", command, got)
		}
	}
}

// What the operator reads after each end of a removal.
func TestRemovalAnswer(t *testing.T) {
	t.Parallel()
	until := time.Date(2026, 1, 2, 12, 34, 56, 0, time.UTC)
	longest := ap.ServerEntry{Name: strings.Repeat("n", ap.MaxServerNameBytes)}
	web := ap.ServerEntry{Name: "web-1"}
	for _, c := range []struct {
		change       lc.ListChange
		err          error
		text, reason string
	}{
		{lc.ListChange{Server: web, Ended: 3, SignedUntil: until}, nil, "Removed web-1. 3 open approvals ended. Signatures already handed out stop working by 12:34:56 UTC (at most 330 s).", ""},
		{lc.ListChange{Server: web, Ended: 1, SignedUntil: until, Unfinished: true}, nil, "Removed web-1. 1 open approval ended. The signer is recovering and ends the rest before it goes on. Signatures already handed out stop working by 12:34:56 UTC (at most 330 s).", ""},
		{lc.ListChange{Server: web}, nil, "Removed web-1. Server names are not checked, so its requests and grants stay, and it still gets signatures. It gets no more read leases.", ""},
		{lc.ListChange{Server: web}, &ap.CodeError{Code: ap.CodeStorageUncertain}, "Outcome unknown. Send /servers web-1 to see whether it is still listed.", "uncertain"},
		{lc.ListChange{Server: web}, os.ErrPermission, "Not removed: the signer could not save it — send the command again", "write_failed"},
		{lc.ListChange{Server: longest}, &ap.CodeError{Code: ap.CodeStorageUncertain}, "Outcome unknown. Send /servers " + longest.Name + " to see whether it is still listed.", "uncertain"},
	} {
		text, reason := removalAnswer(c.change, c.err)
		if text != c.text || reason != c.reason {
			t.Errorf("got %q, %q\nwant %q, %q", text, reason, c.text, c.reason)
		}
	}
}

// The button and its answer fit into Telegram's limits with the longest name.
func TestServersCallbackFits(t *testing.T) {
	t.Parallel()
	name := strings.Repeat("n", ap.MaxServerNameBytes)
	entry := listedServer(name)
	entry.Account, entry.Host = strings.Repeat("a", ap.MaxUserBytes), strings.Repeat("h", ap.MaxHostBytes)
	entry.Fingerprints = nil
	for i := range ap.MaxServerKeys {
		entry.Fingerprints = append(entry.Fingerprints, serverKey(fmt.Sprint(i)))
	}
	slices.Sort(entry.Fingerprints)
	entries := []ap.ServerEntry{entry}
	for i := range 40 {
		other := entry
		other.Name, other.Account = fmt.Sprintf("%0*d", ap.MaxServerNameBytes, i), fmt.Sprint("user", i)
		entries = append(entries, other)
	}
	slices.SortFunc(entries, func(a, b ap.ServerEntry) int { return strings.Compare(a.Name, b.Name) })
	f := newServersFixture(t, true, entries...)
	if got := f.command(t, "/servers "+name); len(got) != 1 || len(got[0]) >= 4096 || !strings.Contains(got[0], entries[9].Name+" and 30 more, so") {
		t.Fatalf("%d messages: %q", len(got), got)
	}
	cb := f.removeButton(t)
	if len(cb.Data) > maxTelegramCallbackBytes {
		t.Fatalf("%d bytes: %s", len(cb.Data), cb.Data)
	}
	if got := f.tap(t, cb); len(got) != 1 || len(got[0]) > maxCallbackAnswer || !strings.HasPrefix(got[0], "Removed "+name) {
		t.Fatalf("answers %q", got)
	}
}
