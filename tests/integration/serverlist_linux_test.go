//go:build integration

// The signer's own server list, end to end: who gets a signature, and what the
// person sees, with every program real (fleet_linux_test.go).
package integration_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/xfer"
)

// enrolled puts every server of the login on the list and turns the checks on.
func (l *login) enrolled(names ...string) {
	l.t.Helper()
	run := l.start("servers", "enroll")
	nextCard(l.t, l.signer).approve()
	run.wait(0, "On the signer's list now: "+strings.Join(names, ", "), "Checks are on")
	requireList(l.t, l.signer, true, names...)
}

// writes lets the agent write on the server with the person's approval, and
// requires that the command ran there.
func (l *login) writes(a *agent, alias, account string, m *machine) {
	l.t.Helper()
	file := fmt.Sprintf("wrote-%d", time.Now().UnixNano())
	call := a.start("run", write(alias, "touch "+file))
	nextCard(l.t, l.signer).approve()
	call.wait().requireRan(l.t)
	requireFile(l.t, m, account, file, true)
}

func requireFile(t *testing.T, m *machine, account, name string, want bool) {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(m.accounts[account], name))
	if err != nil {
		t.Fatal(err)
	}
	if (len(found) == 1) != want {
		t.Errorf("%s is there: %t, want %t", name, len(found) == 1, want)
	}
}

// A laptop that somebody else controls can name production as it likes.
func TestServerListNamesProduction(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		production, staging := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("production", "deploy", production)
		l.has("staging", "deploy", staging)
		l.enrolled("production", "staging")
		a := l.agent("")

		keys := production.fingerprints()
		if len(keys) != 2 {
			t.Fatalf("production has the host keys %q, want 2", keys)
		}
		for i, key := range keys {
			l.forget("staging")
			l.register("staging", "deploy", production, key)
			a.call("run", write("staging", "touch misnamed")).requireRefused(t, tools.VerdictServerNameMismatch,
				"staging is another server on the signer's list. A person must check it.")
			requireNoCard(t, s)

			alias := []string{"scratch", "scratch2"}[i]
			l.register(alias, "deploy", production, key)
			call := a.start("run", write(alias, "touch renamed"))
			c := nextCard(t, s).requireCard(t, "✓ Approve on production", "SERVER: production\n", `⚠️ The requesting machine calls it "`+alias+`".`)
			if !strings.HasPrefix(c.opening, "SERVER: production\n") {
				t.Errorf("the card doesn't lead with production:\n%s", c.opening)
			}
			c.deny()
			call.wait().requireRefused(t, tools.VerdictApprovalDenied)
		}
		requireFile(t, production, "deploy", "misnamed", false)
		requireFile(t, production, "deploy", "renamed", false)

		// The names of the list still work.
		l.writes(a, "production", "deploy", production)
	})
}

// The signature for a gate update names no account, so it is good for the
// listed one too.
func TestServerListNamesUpdateOfUnknownAccount(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		production := newMachine(t, "deploy", "backup")
		l := newLogin(t, s)
		l.has("production", "deploy", production)
		l.enrolled("production")
		l.has("box", "backup", production)
		a := l.agent("")

		call := a.start("update_gate", map[string]any{"alias": "box", "reason": "a new version"})
		c := nextCard(t, s).requireCard(t, "✓ Approve on production (GATE UPDATE)", "SERVER: production\n", `⚠️ The requesting machine calls it "box".`)
		if !strings.HasPrefix(c.opening, "SERVER: production\n") {
			t.Errorf("the card doesn't lead with production:\n%s", c.opening)
		}
		requireTexts(t, c.text, "REPLACES the SSHGate gate binary on production.")
		c.approve()
		if got := call.wait(); got.failed || got.written["verified_alive"] != true {
			t.Errorf("the update: %s%v", got.text, got.written)
		}

		// A command names the account, and that one is not on the list.
		a.call("run", write("box", "touch unlisted")).requireRefused(t, tools.VerdictServerNotEnrolled, "box is not on the signer's list.")
		requireNoCard(t, s)
	})
}

func TestServerListRefusesUnlistedServer(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web, other := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("web", "deploy", web)
		l.enrolled("web")
		l.has("other", "deploy", other)
		a := l.agent("")

		const why = "other is not on the signer's list. A person, not the agent, must run: sshgate servers enroll other"
		a.call("run", write("other", "touch unlisted")).requireRefused(t, tools.VerdictServerNotEnrolled, why)
		a.call("update_gate", map[string]any{"alias": "other", "reason": "a new version"}).requireRefused(t, tools.VerdictServerNotEnrolled, why)
		a.call("run_batch", map[string]any{"alias": "other", "reason": "two at once", "commands": []string{"touch one", "touch two"}}).requireRefused(t, tools.VerdictServerNotEnrolled, why)
		if _, local := s.(*localSigner); local { // the hosted signer has no grants and keeps no transfer keys
			a.call("request_grant", map[string]any{"alias": "other", "scope": "all", "duration_hours": 1, "reason": "a night of work"}).requireSays(t, why)
			box, id := transferKeys(t)
			// The list lacks the server, so its keys go on the card that enrolls it.
			register := l.start("xfer-register", "other", "--box-pub", box, "--id-pub", id)
			c := nextCard(t, s).requireCard(t, "✓ Enroll other", "NEW: other")
			requireTexts(t, c.text, box, id)
			c.deny()
			register.wait(1, "Nothing from this card was saved: it was declined.")
		}
		requireNoCard(t, s)
		requireFile(t, other, "deploy", "*", false)

		call := a.start("revoke_server", map[string]any{"alias": "other", "reason": "it goes away"})
		nextCard(t, s).requireCard(t, "✓ NOT ON YOUR LIST: remove the gate",
			`⚠️ NOT ON YOUR LIST. The requesting machine calls it "other".`, "This only removes the SSHGate gate from that server.", other.fingerprints()[0]).approve()
		if got := call.wait(); got.failed || got.written["remote_cleaned"] != true {
			t.Errorf("the removal: %s%v", got.text, got.written)
		}
		if other.file("deploy", ".sshgate-gate/gate") != "" || strings.Contains(other.file("deploy", ".ssh/authorized_keys"), l.key) {
			t.Error("the gate or its key is still on the server")
		}
		requireList(t, s, true, "web")
	})
}

// transferKeys are the public halves of new transfer keys, as `sshgate add`
// prints them.
func transferKeys(t *testing.T) (box, id string) {
	t.Helper()
	boxKey, err := xfer.GenerateBoxKey()
	if err != nil {
		t.Fatal(err)
	}
	idKey, err := xfer.GenerateIDKey()
	if err != nil {
		t.Fatal(err)
	}
	return boxKey.PublicText(), idKey.PublicText()
}

// paused runs what while the agent's program stands still, so that it can't
// pick up what the person approves meanwhile.
func (a *agent) paused(what func()) {
	a.t.Helper()
	a.signal(syscall.SIGSTOP)
	defer a.signal(syscall.SIGCONT)
	what()
}

func (a *agent) signal(signal syscall.Signal) {
	a.t.Helper()
	if err := a.command.Process.Signal(signal); err != nil {
		a.t.Fatal(err)
	}
}

func TestServerListRemovalBeforePickup(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web, db := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.has("web", "deploy", web)
		l.has("db", "deploy", db)
		l.enrolled("db", "web")
		a := l.agent("")

		gate := filepath.Join(web.accounts["deploy"], ".sshgate-gate/gate")
		before := inode(t, gate)
		for tool, arguments := range map[string]map[string]any{
			"run":         write("web", "touch removed"),
			"update_gate": {"alias": "web", "reason": "a new version"},
		} {
			call := a.start(tool, arguments)
			c := nextCard(t, s)
			a.paused(func() {
				c.approve()
				s.remove("web")
			})
			call.wait().requireSays(t, "a person revoked it or changed the signer's server list. Nothing ran.")
			requireNoCard(t, s)
			requireList(t, s, true, "db")

			again := l.start("servers", "enroll", "web")
			nextCard(t, s).approve()
			again.wait(0, "On the signer's list now: web")
		}
		requireFile(t, web, "deploy", "removed", false)
		if inode(t, gate) != before {
			t.Error("the gate was replaced")
		}
		l.writes(a, "web", "deploy", web)
	})
}

func TestServerListRemovalBeforePickupVerdict(t *testing.T) {
	s := newLocalSigner(t, "")
	web := newMachine(t, "deploy")
	l := newLogin(t, s)
	l.has("web", "deploy", web)
	l.enrolled("web")
	a := l.agent("")
	call := a.start("run", write("web", "touch removed"))
	c := nextCard(t, s)
	a.paused(func() {
		c.approve()
		s.remove("web")
	})
	call.wait().requireRefused(t, tools.VerdictApprovalCanceled)
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		t.Fatal(err)
	}
	return stat.Ino
}

func TestServerListEndsEarlierGrant(t *testing.T) {
	t.Parallel()
	s := newLocalSigner(t, "")
	web := newMachine(t, "deploy")
	l := newLogin(t, s)
	l.has("web", "deploy", web)
	a := l.agent("")
	grant := a.start("request_grant", map[string]any{"alias": "web", "scope": "all", "duration_hours": 1, "reason": "a night of work"})
	nextCard(t, s).requireCard(t, "✓ Approve all displayed commands (STANDING GRANT)", "SERVER NAMES NOT CHECKED.").approve()
	if got := grant.wait(); got.failed {
		t.Fatalf("the grant: %s", got.text)
	}
	a.call("run", write("web", "touch granted")).requireRan(t)
	requireNoCard(t, s)
	requireFile(t, web, "deploy", "granted", true)

	run := l.start("servers", "enroll")
	nextCard(t, s).requireCard(t, "✓ CHECKS ON: enroll web", "⚠️ ENDS", "web").approve()
	run.wait(0, "Checks are on")
	call := a.start("run", write("web", "touch asked"))
	nextCard(t, s).requireCard(t, "✓ Approve on web", "SERVER: web").deny()
	call.wait().requireRefused(t, tools.VerdictApprovalDenied)
	requireFile(t, web, "deploy", "asked", false)
}

// An older program sends its request to /v1/sign and fetches the signature
// from /v1/poll, maybe much later.
func TestServerListEndsEarlierPoll(t *testing.T) {
	t.Parallel()
	s := newHostedSigner(t, "")
	web := newMachine(t, "deploy")
	l := newLogin(t, s)
	l.has("web", "deploy", web)
	approved := func() (path string) {
		t.Helper()
		var status int
		var answer string
		eventually(t, "the audit writer", func() bool {
			status, answer = s.machine("POST", "/v1/sign", map[string]any{"client_id": "laptop", "commands": []map[string]any{
				{"server": "web", "cmd": "touch polled", "ttl_seconds": 60, "host_key_fp": web.fingerprints()[0]}}})
			// The v1 audit writer takes one entry at a time.
			if status == http.StatusInternalServerError && strings.Contains(answer, "audit call") {
				t.Logf("retrying POST /v1/sign after %d %s", status, strings.TrimSpace(answer))
				return false
			}
			return true
		})
		var accepted struct {
			ID string `json:"request_id"`
		}
		if status != http.StatusAccepted || json.Unmarshal([]byte(answer), &accepted) != nil {
			t.Fatalf("submit: %d %s", status, answer)
		}
		nextCard(t, s).approve()
		return "/v1/poll/" + accepted.ID
	}
	first, second := approved(), approved()
	if status, answer := s.machine("GET", first, nil); status != http.StatusOK || !strings.Contains(answer, `"sig":"`) {
		t.Fatalf("while the checks are off, the poll gives no signature: %d %s", status, answer)
	}
	l.enrolled("web")
	for _, path := range []string{first, second} {
		status, answer := s.machine("GET", path, nil)
		if status != http.StatusOK || strings.Contains(answer, `"sig`) || !strings.Contains(answer, "server_list_changed: ") {
			t.Errorf("the poll after it: %d %s", status, answer)
		}
	}
	if status, answer := s.machine("POST", "/v1/sign", map[string]any{"client_id": "laptop", "commands": []map[string]any{
		{"server": "web", "cmd": "touch polled", "ttl_seconds": 60, "host_key_fp": web.fingerprints()[0]}}}); status != http.StatusBadRequest || !strings.Contains(answer, "client_too_old: ") {
		t.Errorf("a new request: %d %s", status, answer)
	}
}

// The keys were registered with the v0.3 signer, which knows no accounts. The
// card shows them for the server that has their label. For another one they are
// as good as none.
func TestServerListNamesEarlierTransferKeys(t *testing.T) {
	t.Parallel()
	s := newLocalSigner(t, "v0.3")
	l := newLogin(t, s)
	l.has("web", "deploy", newMachine(t, "deploy"))
	l.has("db", "deploy", newMachine(t, "deploy"))
	pairs := map[string][2]string{}
	for name, label := range map[string]string{"web": "web", "db": "old-db"} {
		box, id := transferKeys(t)
		pairs[name] = [2]string{box, id}
		register := l.start("xfer-register", name, "--box-pub", box, "--id-pub", id, "--label", label)
		nextCard(t, s).approve()
		register.wait(0, `registered (label "`+label+`")`)
	}
	s.stop()
	s.start("")

	run := l.start("servers", "enroll")
	c := nextCard(t, s).requireCard(t, "✓ CHECKS ON: enroll 2 servers", "USES the transfer keys registered earlier for web.")
	requireTexts(t, c.text, pairs["web"][0], pairs["web"][1])
	requireTexts(t, c.text, `db gets no transfer keys from this card: those registered earlier as "old-db" are not taken over.`)
	requireNoText(t, c.text, pairs["db"][0], pairs["db"][1])
	c.approve()
	run.wait(0, "On the signer's list now: ", "Checks are on")
}

func TestServerListOvertakesCard(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web, other := newMachine(t, "deploy", "backup"), newMachine(t, "deploy")
		first, second := newLogin(t, s), newLogin(t, s)
		first.has("web", "deploy", web)
		first.enrolled("web")
		// Two logins ask for different servers under one name.
		first.has("next", "backup", web)
		second.has("next", "deploy", other)
		early := first.start("servers", "enroll", "next")
		stale := nextCard(t, s)
		late := second.start("servers", "enroll", "next")
		cards := nextCards(t, s, 2)
		fresh := cards[slices.IndexFunc(cards, func(c *card) bool { return c.id != stale.id })]
		fresh.approve()
		late.wait(0, "On the signer's list now: next")

		told := "approved, not applied"
		if _, hosted := s.(*hostedSigner); hosted {
			told = `"enrollment":{"state":"failed","reason":"list_changed"`
		}
		requireTexts(t, stale.approve(), told)
		printed := early.wait(1, "Nothing from this card was saved: the signer's list changed after the card was made.")
		requireNoText(t, printed, "On the signer's list now")
		requireList(t, s, true, "web", "next")
		a := first.agent("")
		a.call("run", write("next", "touch overtaken")).requireRefused(t, tools.VerdictServerNameMismatch)
	})
}

// requireSays requires a failed call with this text for the agent.
func (a toolAnswer) requireSays(t *testing.T, text string) {
	t.Helper()
	data, _ := json.Marshal(a.written)
	if !strings.Contains(a.text+string(data), text) {
		t.Errorf("no %q in %s\n%s", text, a.text, data)
	}
}

func TestServerListReasonInOlderClient(t *testing.T) {
	eachSigner(t, func(t *testing.T, s fleetSigner) {
		web, other := newMachine(t, "deploy"), newMachine(t, "deploy")
		l := newLogin(t, s)
		l.hasGate("v0.3", "web", "deploy", web)
		l.enrolled("web")
		l.hasGate("v0.3", "other", "deploy", other)
		a := l.agent("v0.3")
		const why = "server_not_enrolled: other is not on the signer's list. A person, not the agent, must run: sshgate servers enroll other"
		a.call("run", write("other", "touch old")).requireSays(t, why)
		if _, local := s.(*localSigner); local { // the hosted signer never signs a network read
			read := write("other", "cat /etc/hostname")
			read["network"] = true
			a.call("run", read).requireSays(t, why)
		}
		requireNoCard(t, s)
		requireFile(t, other, "deploy", "old", false)
		l.writes(a, "web", "deploy", web)
	})
}

// Six servers are in use when the signer is updated. The laptop's programs come
// next, the gates last.
func TestServerListAfterUpgrade(t *testing.T) {
	eachSignerOf(t, "v0.3", func(t *testing.T, s fleetSigner) {
		l := newLogin(t, s)
		old := l.agent("v0.3")
		machines := map[string]*machine{}
		names := []string{"s1", "s2", "s3", "s4", "s5", "s6"}
		for _, name := range names {
			machines[name] = newMachine(t, "deploy")
			l.hasGate("v0.3", name, "deploy", machines[name])
			l.writes(old, name, "deploy", machines[name])
		}
		s.stop()
		s.start("")
		requireList(t, s, false)

		seventh := newMachine(t, "deploy")
		l.paste("deploy", seventh)
		add := l.startAdd("s7", "deploy", seventh)
		nextCard(t, s).requireCard(t, "✓ CHECKS ON: enroll 7 servers", "NEW: s7 (deploy), s1 (deploy), ", "s6 (deploy)").approve()
		add.wait(0, `added "s7"`, "On the signer's list now: s7, s1, s2, s3, s4, s5, s6", "Checks are on")
		requireList(t, s, true, append(slices.Clone(names), "s7")...)
		for _, name := range names {
			l.writes(old, name, "deploy", machines[name])
		}

		// The newer program needs the newer gate, and can bring it.
		now := l.agent("")
		update := now.start("update_gate", map[string]any{"alias": "s1", "reason": "the new version"})
		nextCard(t, s).requireCard(t, "✓ Approve on s1 (GATE UPDATE)", "SERVER: s1").approve()
		if got := update.wait(); got.failed {
			t.Errorf("the update of s1: %s%v", got.text, got.written)
		}
		l.writes(now, "s1", "deploy", machines["s1"])
		l.writes(now, "s7", "deploy", seventh)
	})
}
