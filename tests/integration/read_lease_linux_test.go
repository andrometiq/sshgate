//go:build integration

// The read lease, end to end: a server that has it on answers a read only with
// a lease from the signer. Everything is real here, sshd and ssh too
// (sshd_fleet_linux_test.go). The lease is turned on and off with the lines that
// a person can paste.
package integration_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	tg "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/pquerna/otp/totp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	aw "github.com/karthikeyan5/sshgate/src/approvalwire"
	signpkg "github.com/karthikeyan5/sshgate/src/mcp/sign"
	gatessh "github.com/karthikeyan5/sshgate/src/mcp/ssh"
	"github.com/karthikeyan5/sshgate/src/mcp/tools"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// holder is a program that asks the signer for leases, with the key pair that it
// keeps in memory.
type holder struct {
	*login
	key ed25519.PrivateKey
}

func (l *login) holder() holder {
	l.t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return holder{l, key}
}

func (h holder) lease(s *server) aw.ReadLease {
	h.t.Helper()
	signer := signpkg.ApprovalClient{SocketPath: h.signer.socketPath()}
	answer, err := signer.ReadLease(h.t.Context(), s.account, s.fingerprints()[0], hex.EncodeToString(h.key.Public().(ed25519.PublicKey)))
	if err != nil {
		h.t.Fatal(err)
	}
	return answer
}

// line is what `sshgate lease` is to print for command.
func (h holder) line(lease, command string) string {
	h.t.Helper()
	line, err := sigwire.BindLease(lease, h.key, command)
	if err != nil {
		h.t.Fatal(err)
	}
	return line
}

// leaseOn does by hand what `sshgate servers lease on` does: one line for lease.pub.
func (l *login) leaseOn(s *server) {
	l.t.Helper()
	s.byOwner("umask 022; echo " + l.holder().lease(s).Key + " > ~" + s.account + "/.sshgate-gate/lease.pub")
}

// shorter is the signer's lease with less time to live. The signer always gives
// 15 minutes, so the test signs it again, with the signer's own key.
func shorter(t *testing.T, files signerFiles, lease string, life time.Duration) string {
	t.Helper()
	encoded, _, _ := strings.Cut(lease, ".")
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	var l sigwire.Lease
	if err == nil {
		err = json.Unmarshal(payload, &l)
	}
	key, keyErr := signerkit.LoadKey(files.path("lease.key"))
	if err := errors.Join(err, keyErr); err != nil {
		t.Fatal(err)
	}
	l.Exp = l.IssuedAt + int64(life/time.Second)
	short, err := sigwire.IssueLease(key, l)
	if err != nil {
		t.Fatal(err)
	}
	return short
}

// client is the SSH client of the MCP server and the executor, whose leases live
// this long.
func (l *login) client(files signerFiles, life time.Duration) *gatessh.Client {
	signer := signpkg.ApprovalClient{SocketPath: l.signer.socketPath()}
	return &gatessh.Client{KeyPath: filepath.Join(l.root, "ssh", "sshgate_ed25519"), KnownHostsPath: filepath.Join(l.root, "known_hosts"), Timeout: 20 * time.Second,
		Lease: func(ctx context.Context, account, fingerprint, pub string) (aw.ReadLease, error) {
			answer, err := signer.ReadLease(ctx, account, fingerprint, pub)
			if err == nil {
				answer.Lease = shorter(l.t, files, answer.Lease, life)
			}
			return answer, err
		}}
}

func readWith(t *testing.T, client *gatessh.Client, s *server, command string) ran {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	out, errOut, exit, err := client.Run(ctx, "127.0.0.1", s.account, s.port, command)
	if err != nil {
		return ran{string(out), string(errOut) + err.Error(), exit}
	}
	return ran{string(out), string(errOut), exit}
}

func read(alias, command string) map[string]any {
	return map[string]any{"alias": alias, "command": command}
}

// requireRead requires a read that ran and printed exactly this.
func (a toolAnswer) requireRead(t *testing.T, want string) {
	t.Helper()
	if a.failed || a.written["kind"] != "read" || a.written["exit_code"] != 0.0 || a.written["stdout"] != want {
		t.Errorf("the read did not print %q: %s%v", want, a.text, a.written)
	}
}

const noLease = tools.VerdictReadLeaseUnavailable

// rows are the records of the server's audit log, the commands of which must not
// show a lease.
func (s *server) rows() (rows []map[string]any) {
	s.t.Helper()
	log := s.file(s.account, ".sshgate-gate/audit.log")
	requireNoText(s.t, log, "SSHGATE_LEASE")
	for line := range strings.Lines(log) {
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			s.t.Fatal(err)
		}
		rows = append(rows, row)
	}
	return rows
}

func (s *server) requireRow(command, by string, denied any) {
	s.t.Helper()
	if !slices.ContainsFunc(s.rows(), func(row map[string]any) bool {
		named, _ := row["lease_by"].(string)
		return row["command"] == command && named == by && row["deny_reason"] == denied
	}) {
		s.t.Errorf("no audit row for %q by %q with deny_reason %v in %v", command, by, denied, s.rows())
	}
}

func TestReadLeasePlainSSH(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("", "web", web)
	l.enrolled("web")
	l.ssh(web, "echo before").requirePrinted(t, "before\n")

	on := l.start("servers", "lease", "on", "web")
	nextCard(t, l.signer).approve()
	on.wait(0, "Reads on web need a lease now, and one just worked.")
	l.ssh(web, "echo bare").requireRefused(t, sigwire.GateDenyLeaseMissing)
	web.requireRow("echo bare", "", "lease:refused")
	l.ssh(web, strings.TrimSuffix(l.run(0, "lease web id"), "\n")).requirePrinted(t, web.ssh(web.owner, "id").out)
	h := l.holder()
	lease := h.lease(web).Lease
	l.ssh(web, h.line(lease, "echo leased")).requirePrinted(t, "leased\n")
	web.requireRow("echo leased", fmt.Sprintf("local-uid:%d", os.Getuid()), nil)
	// Without a jail: TestLeaseStaysOutOfTheChild.
	if got := l.ssh(web, h.line(lease, "env")); got.exit != 0 || !strings.Contains(got.out, "LOGNAME="+web.account) || strings.Contains(got.out, "SSHGATE_LEASE") {
		t.Errorf("the environment of a leased read: %+v", got)
	}

	// Questions about the gate need none, nor does what a person signed for.
	l.ssh(web, "").requirePrinted(t, "SSHGATE_OK\n")
	if got := l.ssh(web, sigwire.HostKeysCommand); got.exit != 0 || !strings.HasPrefix(got.out, "ssh-ed25519 ") {
		t.Errorf("the host keys: %+v", got)
	}
	l.writes(l.agent(""), "web", web.account, web.machine)

	off := l.start("servers", "lease", "off", "web")
	nextCard(t, l.signer).approve()
	off.wait(0, "Reads on web need no lease.")
	l.ssh(web, "echo after").requirePrinted(t, "after\n")
}

// Whoever has a key line on the server and sees a line with a lease can repeat
// that line until the lease ends, and nothing else.
func TestReadLeaseSeenLine(t *testing.T) {
	t.Parallel()
	signer := newLocalSigner(t, "")
	web := newServer(t)
	l, thief := newLogin(t, signer), newLogin(t, signer)
	l.hasServer("", "web", web)
	l.enrolled("web")
	l.leaseOn(web)
	thief.joins("web", web)

	const life = 20 * time.Second
	h := l.holder()
	made := time.Now()
	seen := h.line(shorter(t, signer.signerFiles, h.lease(web).Lease, life), "echo seen")
	l.ssh(web, seen).requirePrinted(t, "seen\n")
	thief.ssh(web, seen).requirePrinted(t, "seen\n")
	prefix, _, _ := strings.Cut(seen, " ")
	for _, other := range []string{"echo other", "echo seen ", "echo seen; echo other", "SSHGATE_READ1 confined echo seen"} {
		thief.ssh(web, prefix+" "+other).requireRefused(t, sigwire.GateDenyLeaseUse)
	}
	// Bound again by the thief's own program, the lease is no better.
	lease := strings.TrimPrefix(prefix[:strings.LastIndex(prefix, ".")], "SSHGATE_LEASE:")
	thief.ssh(web, thief.holder().line(lease, "echo other")).requireRefused(t, sigwire.GateDenyLeaseUse)
	if took := time.Since(made); took >= life {
		t.Fatalf("this took %v, longer than the lease", took)
	}
	time.Sleep(time.Until(made.Add(life + time.Second)))
	thief.ssh(web, seen).requireRefused(t, sigwire.GateDenyLease+"it is good from ")
}

// revoke shuts out a machine on the page Clients.
func (s *hostedSigner) revoke(machine string) {
	s.t.Helper()
	s.list() // signs in, which uses up the code of this half minute
	secret, _, _ := strings.Cut(strings.SplitN(readOrEmpty(s.t, s.path(operator+".txt")), "totp_secret=", 2)[1], "\n")
	code, err := totp.GenerateCode(strings.TrimSpace(secret), time.Now().Add(30*time.Second))
	if err != nil {
		s.t.Fatal(err)
	}
	if status, answer := s.page("POST", "/ui/clients/"+machine+"/revoke", map[string]string{"step_up_totp": code}); status != http.StatusOK {
		s.t.Fatalf("revoke %s: %d %s", machine, status, answer)
	}
}

func TestReadLeaseAfterARevoke(t *testing.T) {
	t.Parallel()
	signer := newHostedSigner(t, "")
	l, stolen := newLogin(t, signer), newLogin(t, signer.addMachine("stolen"))
	shared, alone := newServer(t), newServer(t)
	for alias, s := range map[string]*server{"shared": shared, "alone": alone} {
		l.hasServer("", alias, s)
		stolen.joins(alias, s)
	}
	l.enrolled("alone", "shared")
	l.leaseOn(shared)
	l.leaseOn(alone)

	thief := stolen.agent("")
	thief.call("run", read("shared", "echo before")).requireRead(t, "before\n")
	shared.requireRow("echo before", "stolen", nil)
	const life = 20 * time.Second
	short := stolen.client(signer.signerFiles, life)
	readWith(t, short, alone, "echo before").requirePrinted(t, "before\n")
	ends := time.Now().Add(life)

	signer.revoke("stolen")
	// Until its lease ends, or another machine reads, it still can.
	thief.call("run", read("shared", "echo last")).requireRead(t, "last\n")
	readWith(t, short, alone, "echo last").requirePrinted(t, "last\n")
	if !time.Now().Before(ends) {
		t.Fatal("this took longer than the lease")
	}

	// The next lease of any other machine brings the cut to the server.
	l.agent("").call("run", read("shared", "echo mine")).requireRead(t, "mine\n")
	thief.call("run", read("shared", "echo again")).requireRefused(t, noLease, sigwire.GateDenyLeaseCut)
	shared.requireRow("echo again", "stolen", "lease:refused")
	thief.call("run", read("shared", "echo again")).requireRefused(t, noLease, "the signer no longer accepts this machine.")

	// Nobody else reads this one, and its lease ends.
	if alone.file(alone.account, ".sshgate-gate/lease.cut") == shared.file(shared.account, ".sshgate-gate/lease.cut") {
		t.Error("the other server knows of the revoke too")
	}
	time.Sleep(time.Until(ends.Add(time.Second)))
	if got := readWith(t, short, alone, "echo again"); got.out != "" || !strings.HasPrefix(got.err, "gate: "+sigwire.GateDenyLease+"it is good from ") {
		t.Errorf("after the end of its lease: %+v", got)
	}
	if got := readWith(t, short, alone, "echo again"); got.out != "" || !strings.Contains(got.err, "the signer no longer accepts this machine.") {
		t.Errorf("a new lease for a revoked machine: %+v", got)
	}
}

func TestReadLeaseSignerLost(t *testing.T) {
	t.Parallel()
	signer := newLocalSigner(t, "")
	web := newServer(t)
	l := newLogin(t, signer)
	l.hasServer("", "web", web)
	l.enrolled("web")
	l.leaseOn(web)
	running := l.agent("")
	running.call("run", read("web", "echo up")).requireRead(t, "up\n")

	signer.stop()
	running.call("run", read("web", "echo on")).requireRead(t, "on\n") // its lease is still good
	a := l.agent("")
	a.call("run", read("web", "echo lost")).requireRefused(t, noLease, "the signer does not answer.", "do not turn the lease off")
	if got := a.call("ping", map[string]any{"alias": "web"}); got.failed || got.written["reachable"] != true {
		t.Errorf("ping: %s%v", got.text, got.written)
	}
	web.byOwner("rm ~/.sshgate-gate/lease.pub")
	a.call("run", read("web", "echo free")).requireRead(t, "free\n")
	if slices.ContainsFunc(web.rows(), func(row map[string]any) bool { return row["command"] == "echo lost" }) {
		t.Error("the read without a lease was sent")
	}
}

func TestReadLeaseOlderClient(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("", "web", web)
	l.enrolled("web")
	a := l.agent("v0.3")
	a.call("run", read("web", "echo old")).requireRead(t, "old\n")
	l.leaseOn(web)
	a.call("run", read("web", "echo old")).requireSays(t, "Update SSHGate where it came from and restart it there")
}

func TestReadLeaseOlderGate(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("v0.3", "web", web)
	l.enrolled("web")
	a := l.agent("")
	for range 2 {
		a.call("run", read("web", "echo still")).requireRead(t, "still\n")
	}
	l.ssh(web, "echo plain").requirePrinted(t, "plain\n")
	// The one question whether it wants leases.
	questions := slices.DeleteFunc(web.rows(), func(row map[string]any) bool { return row["command"] != "SSHGATE_KEYSET_STATUS" })
	if len(questions) != 1 {
		t.Errorf("%d questions to the gate, want 1: %v", len(questions), questions)
	}
}

// A read-only server takes no signed update, so its owner pastes the line that brings
// the gate, and the one that `sshgate servers lease on` prints.
func TestReadLeaseReadOnlyServer(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("v0.3", "web", web)
	web.byOwner("rm ~/.sshgate-gate/gate.pub")
	l.forget("web")
	l.register("web", web.account, web.machine)
	if entry, ok := l.servers().Get("web"); !ok || !entry.ReadOnly {
		t.Fatalf("%+v %v", entry, ok)
	}
	a := l.agent("")
	a.call("run", read("web", "echo old gate")).requireRead(t, "old gate\n")

	gate, err := os.ReadFile(fleetProgram(t, "", "gate"))
	if err != nil {
		t.Fatal(err)
	}
	directory := "~" + web.account + "/.sshgate-gate/"
	web.byOwner("cat > "+directory+"gate.new && chmod 755 "+directory+"gate.new && mv "+directory+"gate.new "+directory+"gate", gate...)
	l.enrolled("web")
	_, line, _ := strings.Cut(l.run(1, "servers lease on web", "Run this line on web over your own login"), "\n\n  ")
	line, _, _ = strings.Cut(line, "\n")
	web.byOwner(line)
	l.run(0, "servers lease on web", "Reads on web need a lease now, and one just worked.")
	if web.file(web.account, ".sshgate-gate/gate.pub") != "" {
		t.Fatal("the server is not read-only any more")
	}
	l.ssh(web, "echo bare").requireRefused(t, sigwire.GateDenyLeaseMissing)
	// This agent has asked the old gate. The refusal makes it ask again.
	a.call("run", read("web", "echo leased")).requireRefused(t, noLease, sigwire.GateDenyLeaseMissing)
	a.call("run", read("web", "echo leased")).requireRead(t, "leased\n")
	l.agent("").call("run", read("web", "echo new")).requireRead(t, "new\n")
}

// The executor asks for its own leases: without one, the batch would end at its
// first step.
func TestReadLeaseExecutorBatch(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("", "web", web)
	l.enrolled("web")
	l.leaseOn(web)
	l.startExecutor()
	a := l.agent("")
	submitted := a.call("run_batch", map[string]any{"alias": "web", "reason": "look, then write", "async": true, "commands": []string{"echo looked", "touch written"}})
	id, _ := submitted.written["request_id"].(string)
	if submitted.failed || id == "" {
		t.Fatalf("submit: %s%v", submitted.text, submitted.written)
	}
	nextCard(t, l.signer).approve()
	got := a.call("await_approvals", map[string]any{"request_ids": []string{id}, "timeout_seconds": 55})
	var answer tools.AwaitApprovalsOutput
	if data, err := json.Marshal(got.written); err != nil || json.Unmarshal(data, &answer) != nil || len(answer.Items) != 1 {
		t.Fatalf("%s%v", got.text, got.written)
	}
	if job := answer.Items[0]; job.Class != "succeeded" || !slices.Equal(job.ExecutedOrdinals, []int{1, 2}) || len(job.Results) != 2 || job.Results[0].Stdout != "looked\n" {
		t.Errorf("the job: %+v", job)
	}
	requireFile(t, web.machine, web.account, "written", true)
	web.requireRow("echo looked", fmt.Sprintf("local-uid:%d", os.Getuid()), nil)
}

// With MaxSessions 1, sshd refuses the read's session until the one for the
// question whether the gate wants a lease is gone.
func TestReadLeaseOneSession(t *testing.T) {
	t.Parallel()
	signer := newLocalSigner(t, "")
	web := newServer(t, "MaxSessions 1")
	l := newLogin(t, signer)
	l.hasServer("", "web", web)
	l.enrolled("web")
	l.leaseOn(web)
	for range 20 { // each asks on its first connection
		readWith(t, l.client(signer.signerFiles, 15*time.Minute), web, "echo one").requirePrinted(t, "one\n")
	}
	batch := l.agent("").call("run_batch", map[string]any{"alias": "web", "commands": []string{"echo 1", "echo 2", "echo 3"}})
	if batch.failed || !strings.Contains(batch.text+fmt.Sprint(batch.written), "3\n") {
		t.Errorf("the batch: %s%v", batch.text, batch.written)
	}
}

// A read ends with its lease, and what it printed until then arrives.
func TestReadLeaseEndsRunningRead(t *testing.T) {
	t.Parallel()
	signer := newLocalSigner(t, "")
	web := newServer(t)
	l := newLogin(t, signer)
	l.hasServer("", "web", web)
	l.enrolled("web")
	l.leaseOn(web)
	// A pipe that this test holds open: the read has no end, but it doesn't outlive the test.
	path := filepath.Join(web.home, "log")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	if _, err := log.WriteString("first\n"); err != nil {
		t.Fatal(err)
	}
	const life = 6 * time.Second
	start := time.Now()
	got := readWith(t, l.client(signer.signerFiles, life), web, "cat log")
	if want := (ran{"first\n", "gate: " + sigwire.GateLeaseEnded + "\n", 77}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if took := time.Since(start); took < life-2*time.Second || took > life+10*time.Second {
		t.Errorf("the read took %v, its lease %v", took, life)
	}
	web.requireRow("cat log", fmt.Sprintf("local-uid:%d", os.Getuid()), "lease:ended")
}

func TestReadLeaseStopReads(t *testing.T) {
	t.Parallel()
	signer := newLocalSigner(t, "")
	web, open := newServer(t), newServer(t)
	l := newLogin(t, signer)
	l.hasServer("", "web", web)
	l.hasServer("", "open", open)
	l.enrolled("open", "web")
	l.leaseOn(web)
	l.agent("").call("run", read("web", "echo before")).requireRead(t, "before\n")

	// tap uses the button of /live and gives the message that comes for it.
	tap := func(line, button string) string {
		t.Helper()
		shown := signer.ask("/live", func(answer []tg.Message) bool { return buttonOf(answer[0], button) != "" })[0]
		requireTexts(t, shown.Text, line)
		signer.tap(shown, button)
		var text string
		eventually(t, "the message after "+button, func() bool {
			all := signer.telegram.Messages()
			last := all[len(all)-1]
			text = last.Text
			return last.MessageID > shown.MessageID
		})
		return text
	}
	requireTexts(t, tap("Reads with a lease: web.", "Stop reads"), "No more read leases. Servers with the lease on stop answering reads within 15 minutes; servers without it still answer.", "Read leases: stopped.")
	a := l.agent("")
	a.call("run", read("web", "echo stopped")).requireRefused(t, noLease, "the user stopped reads at the signer.")
	a.call("run", read("open", "echo open")).requireRead(t, "open\n")
	l.writes(a, "web", web.account, web.machine)

	requireTexts(t, tap("Read leases: stopped.", "Allow reads"), "Read leases are handed out again.")
	a.call("run", read("web", "echo allowed")).requireRead(t, "allowed\n")
}
