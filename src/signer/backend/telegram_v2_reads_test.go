package backend

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	st "github.com/karthikeyan5/sshgate/src/approvalplan/statetest"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	"github.com/karthikeyan5/sshgate/src/serverlist"
)

type readsFixture struct {
	*slcFixture
	dir  string
	core *signerkit.Service
}

func newReadsFixture(t *testing.T) readsFixture {
	t.Helper()
	f := readsFixture{slcFixture: newSLCFixture(t), dir: t.TempDir()}
	var err error
	if f.backend.ReadLeases, err = signerkit.OpenReadLeases(f.dir); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if f.core, err = signerkit.New(signerkit.Config{Signer: key, Audit: signerkit.NewAppendOnlySink(io.Discard), ReadLeases: f.backend.ReadLeases}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.core.Close() })
	return f
}

func (f readsFixture) read(t *testing.T, name string) error {
	t.Helper()
	e := listedServer(name)
	request := aw.ReadLeaseRequest{Account: e.Account, Fingerprint: e.Fingerprints[0], Pub: strings.Repeat("ab", 32)}
	_, err := f.core.ReadLease(t.Context(), "local-uid:1000", request, serverlist.List{Entries: []ap.ServerEntry{e}}, time.Now(), 0)
	return err
}

// answer is the one message that send brings: its text and its last button.
func (f readsFixture) answer(t *testing.T, send func()) (string, tgbotapi.InlineKeyboardButton) {
	t.Helper()
	f.sent(t)
	f.api.reset()
	send()
	sent := f.sent(t)
	if len(sent) != 1 || sent[0].form.Get("chat_id") != "42" {
		t.Fatalf("sent %+v", sent)
	}
	return sent[0].form.Get("text"), lastButton(t, sent[0])
}

func lastButton(t *testing.T, call approvalAPICall) tgbotapi.InlineKeyboardButton {
	t.Helper()
	var last tgbotapi.InlineKeyboardButton
	markup := call.form.Get("reply_markup")
	if markup == "" {
		return last
	}
	for _, row := range decodeMarkup(t, markup).Rows {
		last = tgbotapi.NewInlineKeyboardButtonData(row[0].Text, row[0].Data)
	}
	return last
}

func (f readsFixture) live(t *testing.T) (string, tgbotapi.InlineKeyboardButton) {
	t.Helper()
	return f.answer(t, func() { f.backend.dispatch(commandUpdate(1, "/live")) })
}

func readsTap(b tgbotapi.InlineKeyboardButton) *tgbotapi.CallbackQuery {
	return &tgbotapi.CallbackQuery{ID: "reads", From: &tgbotapi.User{ID: 42}, Message: &tgbotapi.Message{MessageID: 7, Chat: &tgbotapi.Chat{ID: 42, Type: "private"}}, Data: *b.CallbackData}
}

func (f readsFixture) tapped(t *testing.T, b tgbotapi.InlineKeyboardButton) (string, tgbotapi.InlineKeyboardButton) {
	t.Helper()
	return f.answer(t, func() { f.backend.dispatch(tgbotapi.Update{CallbackQuery: readsTap(b)}) })
}

func TestLiveShowsWhoReads(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newReadsFixture(t)
		want := func(line, label string) {
			t.Helper()
			if text, button := f.live(t); text != "Nothing live.\n\n"+line || button.Text != label {
				t.Fatalf("%q with %q, want %q with %q", text, button.Text, line, label)
			}
		}
		want("Reads with a lease: none.", "Stop reads")
		names := []string{"web-1"}
		for i := range readsShown {
			names = append(names, fmt.Sprintf("app-%02d", i))
		}
		for i, name := range names {
			if err := f.read(t, name); err != nil {
				t.Fatal(err)
			}
			switch i {
			case 0:
				want("Reads with a lease: web-1.", "Stop reads")
			case 1:
				want("Reads with a lease: app-00, web-1.", "Stop reads")
			}
		}
		slices.Sort(names)
		want("Reads with a lease: "+strings.Join(names[:readsShown], ", ")+" and 1 more.", "Stop reads")

		// The engine isn't needed to stop reads.
		f.runtime.currentErr = &ap.CodeError{Code: ap.CodeLifecycleUnavailable}
		if text, button := f.live(t); !strings.HasPrefix(text, "signer recovering") || button.Text != "Stop reads" {
			t.Fatalf("%q with %q", text, button.Text)
		}
		f.runtime.currentErr = nil

		time.Sleep(15 * time.Minute)
		want("Reads with a lease: none.", "Stop reads")
		f.backend.ReadLeases = nil
		f.sent(t)
		f.api.reset()
		f.backend.dispatch(commandUpdate(2, "/live"))
		if sent := f.sent(t); len(sent) != 1 || sent[0].form.Get("text") != "Nothing live." || sent[0].form.Get("reply_markup") != "" {
			t.Fatalf("a signer without leases: %+v", sent)
		}
	})
}

func TestStopAndAllowReads(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newReadsFixture(t)
		done := make(chan error, 1)
		go func() { done <- f.engine.Run(t.Context()) }()
		t.Cleanup(func() { f.engine.Close(); <-done })
		_, stop := f.live(t)

		// Only the owner, in the private chat, can use the button.
		for name, change := range map[string]func(*tgbotapi.CallbackQuery){
			"stranger": func(cb *tgbotapi.CallbackQuery) { cb.From.ID = 99 },
			"group":    func(cb *tgbotapi.CallbackQuery) { cb.Message.Chat = &tgbotapi.Chat{ID: -5, Type: "group"} },
		} {
			tap := readsTap(stop)
			change(tap)
			f.tap(t, tap)
			if _, stopped := f.backend.ReadLeases.Stopped(); stopped || len(f.sent(t)) != 0 {
				t.Fatalf("MUTATION-EFFECT reads-stopped-by-another\n%s: stopped %v", name, stopped)
			}
		}
		if err := f.read(t, "web-1"); err != nil {
			t.Fatal(err)
		}

		f.cmdAudit.events = nil
		text, allow := f.tapped(t, stop)
		if text != "No more read leases. Servers with the lease on stop answering reads within 15 minutes; servers without it still answer.\n\nRead leases: stopped." || allow.Text != "Allow reads" {
			t.Fatalf("%q with %q", text, allow.Text)
		}
		if err := f.read(t, "web-1"); err == nil {
			t.Fatal("MUTATION-EFFECT reads-not-stopped\na lease after the stop")
		}
		if text, button := f.live(t); text != "Nothing live.\n\nRead leases: stopped." || *button.CallbackData != *allow.CallbackData {
			t.Fatalf("%q with %q", text, *button.CallbackData)
		}
		if text, button := f.tapped(t, allow); text != "Read leases are handed out again.\n\nReads with a lease: web-1." || button.Text != "Stop reads" {
			t.Fatalf("%q with %q", text, button.Text)
		}
		if err := f.read(t, "web-1"); err != nil {
			t.Fatal(err)
		}
		if got := transitions(f.cmdAudit); !slices.Equal(got, []string{"reads_stopped", "reads_allowed"}) || f.cmdAudit.events[0].ApprovedBy != f.backend.approvalOperator() {
			t.Fatalf("audit %+v", f.cmdAudit.events)
		}

		// The old "Allow reads" doesn't end a later stop.
		f.tapped(t, stop)
		later := time.Now().Add(time.Hour)
		if err := os.Chtimes(filepath.Join(f.dir, "reads-stopped"), later, later); err != nil {
			t.Fatal(err)
		}
		text, button := f.tapped(t, allow)
		if _, stopped := f.backend.ReadLeases.Stopped(); !stopped || !strings.Contains(text, "stopped again") || *button.CallbackData == *allow.CallbackData {
			t.Fatalf("MUTATION-EFFECT old-allow-button\nstopped %v: %q", stopped, text)
		}
		f.tapped(t, button)

		// Grants go on, and the answer says so. The line stays on the message when a
		// grant there is revoked.
		for i, alias := range []string{"web-1", "db-1"} {
			f.approveDirect(t, st.PrincipalA, slcGrantDraft(i+1, alias, time.Hour, f.clock.Wall()), 0)
		}
		if text, _ := f.tapped(t, stop); !strings.Contains(text, " Grants still live: 2. They can also read: revoke them with /live.") {
			t.Fatalf("%q", text)
		}
		text, _ = f.live(t)
		if !strings.Contains(text, "\n\nRead leases: stopped.\n\n") {
			t.Fatalf("%q", text)
		}
		revoke := decodeMarkup(t, f.sent(t)[0].form.Get("reply_markup")).Rows[0][0]
		tap := readsTap(tgbotapi.NewInlineKeyboardButtonData(revoke.Text, revoke.Data))
		tap.Message.MessageID = 1
		f.tap(t, tap)
		synctest.Wait()
		for _, edit := range f.calls("editMessageText") {
			if !strings.Contains(edit.form.Get("text"), "Read leases: stopped.") || lastButton(t, edit).Text != "Allow reads" {
				t.Fatalf("%+v", edit.form)
			}
		}
	})
}

// A stop that can't be saved is not reported as one.
func TestStopReadsFails(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newReadsFixture(t)
		_, stop := f.live(t)
		if err := os.RemoveAll(f.dir); err != nil {
			t.Fatal(err)
		}
		f.cmdAudit.events = nil
		if text, _ := f.tapped(t, stop); text != "The signer could not save this for certain. What holds now:\n\nReads with a lease: none." {
			t.Fatalf("%q", text)
		}
		if got := transitions(f.cmdAudit); !slices.Equal(got, []string{"live_refused{write_failed}"}) {
			t.Fatalf("audit %q", got)
		}
		// With a file in the way of its directory, nobody can tell.
		if err := os.WriteFile(f.dir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if text, button := f.live(t); !strings.Contains(text, "Read leases: stopped, because") || button.Text != "" {
			t.Fatalf("%q with %q", text, button.Text)
		}
	})
}
