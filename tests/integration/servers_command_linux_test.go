//go:build integration

// `sshgate servers` and the end of `sshgate add`, as a person runs them on a
// laptop, against both signers.
package integration_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
)

func TestServersEnrollAndCheck(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		db, web := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("db", "deploy", db)
		l.has("web", "deploy", web)
		l.run(1, "servers check", "db: NOT on the list", "web: NOT on the list", "Checks are off: the signer signs for any server name.",
			"To enroll every server and turn checks on: sshgate servers enroll")

		declined := l.start("servers", "enroll")
		nextCard(t, s).deny()
		declined.wait(1, "Nothing from this card was saved: it was declined.", "Checks are still off. To go on: sshgate servers enroll")
		requireList(t, s, false)

		first := l.start("servers", "enroll")
		c := nextCard(t, s).requireCard(t, "✓ CHECKS ON: enroll 2 servers", "ENROLL 2 SERVERS on your signer's list:", "NEW: db (deploy), web (deploy)", "CHECKS TURN ON with this approval.")
		for name, m := range map[string]*machine{"db": db, "web": web} {
			requireTexts(t, c.text, fmt.Sprintf("NEW: %s · deploy@127.0.0.1:%d", name, m.port))
			for _, key := range m.fingerprints() {
				requireTexts(t, c.text, key)
			}
		}
		c.approve()
		first.wait(0, "Reading the host keys of 2 servers...", "db: to enroll, 2 host keys", "web: to enroll, 2 host keys", "This turns checks on.",
			"Asking for approval, card 1 of 1: db, web", "On the signer's list now: db, web", "Checks are on", `Run "sshgate servers enroll" on every other machine`)
		requireList(t, s, true, "db", "web")

		again := l.run(0, "servers enroll", "db: on the list", "web: on the list", "Checks are on")
		requireNoText(t, again, "Asking for approval", "Not enrolled yet")
		l.run(0, "servers check", "db: on the list", "web: on the list", "Checks are on")
		requireNoCard(t, s)

		// One more server, while the checks are on.
		cache := newMachine(t, "deploy")
		l.has("cache", "deploy", cache)
		l.run(1, "servers check", "cache: NOT on the list", "Not enrolled yet: cache", "To enroll what is missing or changed: sshgate servers enroll cache")
		more := l.start("servers", "enroll", "cache")
		nextCard(t, s).requireCard(t, "✓ Enroll cache", "NEW").approve()
		more.wait(0, "On the signer's list now: cache")
		requireList(t, s, true, "cache", "db", "web")

		// Someone takes a server off the list, and it comes back.
		s.remove("db")
		l.run(1, "servers check", "db: NOT on the list")
		back := l.start("servers", "enroll")
		nextCard(t, s).requireCard(t, "✓ Enroll db", "NEW").approve()
		back.wait(0, "On the signer's list now: db")
	})
}

// Someone else at the signer still uses servers that this laptop doesn't know.
func TestServersEnrollWarnsOfOtherLogins(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web, archive := newMachine(t, "deploy"), newMachine(t, "deploy")
		l, other := newLogin(t, s), newLogin(t, s)
		l.has("web", "deploy", web)
		other.has("archive", "deploy", archive)
		a := other.agent("")
		other.writes(a, "archive", "deploy", archive)
		waiting := a.start("run", write("archive", "touch waiting"))
		asked := nextCard(t, s)

		run := l.start("servers", "enroll")
		cards := nextCards(t, s, 2)
		c := cards[slices.IndexFunc(cards, func(c *card) bool { return c.id != asked.id })]
		c.requireCard(t, "✓ CHECKS ON: enroll web", `⚠️ These will stop working until you enroll them: "archive".`).approve()
		run.wait(0, "On the signer's list now: web")
		waiting.wait().requireSays(t, "because the signer's server list changed")
		requireNoCard(t, s)
		requireFile(t, archive, "deploy", "waiting", false)
		a.call("run", write("archive", "touch refused")).requireRefused(t, tools.VerdictServerNotEnrolled, "sshgate servers enroll archive")

		theirs := other.start("servers", "enroll")
		nextCard(t, s).requireCard(t, "✓ Enroll archive", "NEW").approve()
		theirs.wait(0, "On the signer's list now: archive")
		other.writes(a, "archive", "deploy", archive)
	})
}

// A card outlives the command that asked for it.
func TestServersEnrollStopped(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		l := newLogin(t, s)
		l.has("web", "deploy", newMachine(t, "deploy"))
		run := l.start("servers", "enroll")
		c := nextCard(t, s)
		eventually(t, "the command to wait", func() bool { return strings.Contains(run.printed.String(), "You can stop this command") })
		if err := run.command.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
		run.wait(1, "If the card is still open, it can still be approved, and then it counts.")
		c.approve()
		requireList(t, s, true, "web")
		l.run(0, "servers enroll", "web: on the list", "Checks are on")
		requireNoCard(t, s)
	})
}

func TestServersEnrollChangedHostKey(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web := newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("web", "deploy", web)
		l.enrolled("web")
		a := l.agent("")

		// One more key: the machine is still known by its first one.
		web.setKeys(web.keys[0], web.keys[1], newHostKey(t, "ecdsa-384"))
		l.run(1, "servers check", "web: on the list, but changed", "sshgate servers enroll web")
		run := l.start("servers", "enroll")
		nextCard(t, s).requireCard(t, "✓ CHECK THE WARNINGS: enroll web", "⚠️ HOST KEYS CHANGED: web. 1 added, 0 removed.").approve()
		run.wait(0, "web: to enroll, 3 host keys", "On the signer's list now: web")
		l.writes(a, "web", "deploy", web)

		// SSH no longer connects after a new installation.
		web.reinstall()
		l.run(1, "servers check", "web: on the list, but not compared: unreachable:", "host key mismatch")
		requireNoCard(t, s)

		// Another laptop meets the machine for the first time. Only by name may it
		// take the place of the old one.
		next := newLogin(t, s)
		next.has("web", "deploy", web)
		next.run(1, "servers check", "web: the list has another server or account under this name. If this one replaces it, run: sshgate servers enroll web")
		next.run(1, "servers enroll", "web: not done: the list has another server or account under this name.")
		requireNoCard(t, s)
		b := next.agent("")
		b.call("run", write("web", "touch unknown")).requireRefused(t, tools.VerdictServerNameMismatch)
		run = next.start("servers", "enroll", "web")
		nextCard(t, s).requireCard(t, "✓ DIFFERENT HOST KEY: enroll web", "⚠️ DIFFERENT HOST KEY: web (deploy). It was reinstalled, or this is another server with the same name, or something is posing as it.").approve()
		run.wait(0, "On the signer's list now: web")
		next.writes(b, "web", "deploy", web)
		requireList(t, s, true, "web")

		// Installed once more, and this time the first laptop adds it again. It
		// must forget both what it knows about the old one.
		web.reinstall()
		l.forget("web")
		l.paste("deploy", web)
		l.startAdd("web", "deploy", web).wait(1, "host key mismatch")
		if err := os.Remove(filepath.Join(l.root, "known_hosts")); err != nil {
			t.Fatal(err)
		}
		add := l.startAdd("web", "deploy", web)
		nextCard(t, s).requireCard(t, "✓ DIFFERENT HOST KEY: enroll web", "⚠️ DIFFERENT HOST KEY: web (deploy).").approve()
		add.wait(0, `added "web"`, "On the signer's list now: web")
		l.writes(a, "web", "deploy", web)
	})
}

// Each account of a machine has its own transfer keys on the signer.
func TestServersEnrollTwoAccounts(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		box := newMachine(t, "deploy", "backup")
		l := newLogin(t, s)
		l.has("web", "deploy", box)
		l.has("web-backup", "backup", box)
		_, local := s.(*localSigner)
		if local {
			boxKey, id := transferKeys(t)
			register := l.start("xfer-register", "web", "--box-pub", boxKey, "--id-pub", id)
			nextCard(t, s).approve()
			register.wait(0, "web")
		}
		run := l.start("servers", "enroll")
		lines := []string{"⚠️ SAME HOST KEY as web-backup: web (deploy). One machine, two accounts?", "⚠️ SAME HOST KEY as web: web-backup (backup). One machine, two accounts?"}
		if local {
			lines = append(lines, "USES the transfer keys registered earlier for web.")
		}
		c := nextCard(t, s).requireCard(t, "✓ CHECK THE WARNINGS, CHECKS ON: enroll 2 servers", lines...)
		if local {
			requireNoText(t, c.text, "transfer keys for web-backup", "transfer keys registered earlier for web-backup")
		} else {
			requireNoText(t, c.text, "transfer keys")
		}
		c.approve()
		run.wait(0, "On the signer's list now: web, web-backup")
		l.run(0, "servers enroll", "web: on the list", "web-backup: on the list")
		requireNoCard(t, s)
		a := l.agent("")
		l.writes(a, "web", "deploy", box)
		l.writes(a, "web-backup", "backup", box)

		s.remove("web-backup")
		requireList(t, s, true, "web")
		a.call("run", write("web-backup", "touch removed")).requireRefused(t, tools.VerdictServerNotEnrolled)
		l.writes(a, "web", "deploy", box)
	})
}

func TestServersEnrollTwoCards(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		l := newLogin(t, s)
		var names []string
		for i := range 33 {
			names = append(names, fmt.Sprintf("s%02d", i+1))
			l.has(names[i], "deploy", newMachine(t, "deploy"))
		}
		run := l.start("servers", "enroll")
		first := nextCard(t, s).requireCard(t, "✓ Enroll 32 servers", "ENROLL 32 SERVERS", "s32 (deploy)")
		requireNoText(t, first.text, "CHECKS TURN ON", "s33 (deploy)", "NEW: s33")
		first.approve()
		var second *card
		eventually(t, "the second card", func() bool {
			cards := s.open()
			if len(cards) == 1 && cards[0].id != first.id {
				second = cards[0]
			}
			return second != nil
		})
		requireList(t, s, false, names[:32]...)
		second.requireCard(t, "✓ CHECKS ON: enroll s33", "NEW", "CHECKS TURN ON").approve()
		run.wait(0, "card 1 of 2: s01, s02", "On the signer's list now: s01, s02", "card 2 of 2: s33", "On the signer's list now: s33", "Checks are on")
		requireList(t, s, true, names...)
	})
}

// requireConsole does what the card asks for: it runs the commands on the
// server's own console and compares what they print with the card.
func (c *card) requireConsole(t *testing.T, m *machine, account string, transferKeys bool) {
	t.Helper()
	requireTexts(t, c.text, "On the server's own console, not over SSH, run:\ngrep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -\n",
		fmt.Sprintf("The output must show exactly these %d keys.", len(m.keys)))
	printed := m.console(account, "grep -h . /etc/ssh/ssh_host_*.pub | ssh-keygen -lf -")
	keys := regexp.MustCompile(`SHA256:\S+`).FindAllString(printed, -1)
	if len(keys) != len(m.keys) {
		t.Errorf("the console shows %d host keys, want %d:\n%s", len(keys), len(m.keys), printed)
	}
	for _, key := range keys {
		requireTexts(t, c.text, key)
	}
	if !transferKeys {
		requireNoText(t, c.text, "genkeys")
		return
	}
	requireTexts(t, c.text, "On the same console, as "+account+", run: ~/.sshgate-gate/gate genkeys\nIt must print exactly these two keys.")
	pair := regexp.MustCompile(`(?m)^sshgate-xfer-.*$`).FindAllString(m.console(account, "~/.sshgate-gate/gate genkeys"), -1)
	if len(pair) != 2 {
		t.Errorf("the console shows the transfer keys %q, want 2", pair)
	}
	requireTexts(t, c.text, pair...)
}

func TestAddWithChecksOn(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		_, local := s.(*localSigner)
		web, db := newMachine(t, "deploy", "backup"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.paste("deploy", web)
		first := l.startAdd("web", "deploy", web)
		c := nextCard(t, s).requireCard(t, "✓ CHECKS ON: enroll web", "NEW: web · deploy@127.0.0.1")
		c.requireConsole(t, web, "deploy", local)
		c.approve()
		first.wait(0, `added "web"`, "This turns checks on.", "On the signer's list now: web", "Checks are on")

		l.paste("deploy", db)
		declined := l.startAdd("db", "deploy", db)
		c = nextCard(t, s).requireCard(t, "✓ Enroll db", "NEW: db · deploy@127.0.0.1")
		c.requireConsole(t, db, "deploy", local)
		c.deny()
		printed := declined.wait(0, `added "db"`, "Nothing from this card was saved: it was declined.")
		if local {
			requireTexts(t, printed, "To enroll it later, run the xfer-register command below", "The server is added; to enable transfers, run (it enrolls the server too, if the signer needs that):", "sshgate xfer-register db")
		} else {
			requireTexts(t, printed, "To enroll it later: sshgate servers enroll db")
			requireTexts(t, printed, "This signer keeps no transfer keys, so no transfers with db are possible.")
			requireNoText(t, printed, "xfer-register")
		}
		a := l.agent("")
		a.call("run", write("db", "touch early")).requireRefused(t, tools.VerdictServerNotEnrolled, "sshgate servers enroll db")
		later := l.start("servers", "enroll", "db")
		nextCard(t, s).requireCard(t, "✓ Enroll db").approve()
		later.wait(0, "On the signer's list now: db")
		l.writes(a, "db", "deploy", db)

		l.paste("backup", web)
		second := l.startAdd("web-backup", "backup", web)
		lines := []string{"⚠️ SAME HOST KEY as web: web-backup (backup). One machine, two accounts?"}
		if local {
			lines = append(lines, "ADDS transfer keys for web-backup")
		}
		c = nextCard(t, s).requireCard(t, "✓ CHECK THE WARNINGS: enroll web-backup", lines...)
		requireNoText(t, c.text, "REPLACES", "DROPS", "transfer keys of web.")
		c.requireConsole(t, web, "backup", local)
		c.approve()
		second.wait(0, `added "web-backup"`, "On the signer's list now: web-backup")
		l.writes(a, "web-backup", "backup", web)

		// A read-only server asks nobody.
		logs := newMachine(t, "reader")
		l.paste("reader", logs)
		l.startAdd("logs", "reader", logs, "--read-only").wait(0, "A read-only server needs no signature. To put it on the signer's list too: sshgate servers enroll logs")
		requireNoCard(t, s)
		readOnly := l.start("servers", "enroll", "logs")
		nextCard(t, s).requireCard(t, "✓ Enroll logs", "read-only").approve()
		readOnly.wait(0, "On the signer's list now: logs")
		requireList(t, s, true, "db", "logs", "web", "web-backup")
	})
}

// Adding one server while checks are off must not stop another server in use
// that cannot be read.
func TestAddKeepsChecksOff(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		old, web := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("old", "deploy", old)
		a := l.agent("")
		l.writes(a, "old", "deploy", old)

		// Give old another host key so `sshgate add` cannot read it, then put
		// its keys back afterwards to prove it still gets signatures.
		old.mu.Lock()
		saved := slices.Clone(old.keys)
		old.mu.Unlock()
		old.setKeys(newHostKey(t, "ed25519"))

		l.paste("deploy", web)
		add := l.startAdd("web", "deploy", web)
		nextCard(t, s).requireCard(t, "✓ Enroll web", "NEW: web · deploy@127.0.0.1", "Checks stay OFF after this card.").approve()
		printed := add.wait(0, `added "web"`, "On the signer's list now: web", "Not on the signer's list: old", "Checks stay off")
		requireNoText(t, printed, "This turns checks on")
		requireList(t, s, false, "web")

		old.setKeys(saved...)
		l.writes(a, "old", "deploy", old)
		l.writes(a, "web", "deploy", web)
	})
}

// Servers that `sshgate add` has enrolled can send each other a file. Two of them
// are accounts of one machine: the keys of the second leave those of the first.
func TestAddedServersTransfer(t *testing.T) {
	t.Parallel()
	s := newLocalSigner(t, "")
	l := newLogin(t, s)
	shared, other := newMachine(t, "deploy", "backup"), newMachine(t, "deploy")
	homes := map[string]string{}
	for _, server := range []struct {
		name, account string
		on            *machine
	}{{"web", "deploy", shared}, {"web-backup", "backup", shared}, {"db", "deploy", other}} {
		l.paste(server.account, server.on)
		add := l.startAdd(server.name, server.account, server.on)
		nextCard(t, s).approve()
		add.wait(0, "On the signer's list now: "+server.name)
		homes[server.name] = server.on.accounts[server.account]
	}
	a := l.agent("")
	for i, way := range [][2]string{{"web", "db"}, {"web-backup", "db"}, {"db", "web"}, {"db", "web-backup"}} {
		from, to := way[0], way[1]
		secret := fmt.Sprintf("not for the agent, %d", i)
		source, target := filepath.Join(homes[from], "secret"), filepath.Join(homes[to], fmt.Sprintf("secret-%d", i))
		if err := os.WriteFile(source, []byte(secret), 0o600); err != nil {
			t.Fatal(err)
		}
		call := a.start("transfer", map[string]any{"src_alias": from, "src_path": source, "dest_alias": to, "dest_path": target, "reason": "a new home"})
		nextCard(t, s).requireCard(t, "✓ Approve "+from+" → "+to+" (SECRET TRANSFER)", "FROM: "+from+"   TO: "+to).approve()
		if got := call.wait(); got.failed || strings.Contains(got.text, secret) {
			t.Errorf("%s to %s: %s%v", from, to, got.text, got.written)
		}
		if got := readOrEmpty(t, target); got != secret {
			t.Errorf("%s got %q from %s", to, got, from)
		}
	}
}
