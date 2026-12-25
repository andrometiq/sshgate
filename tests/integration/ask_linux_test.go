//go:build integration

// An agent asks the signer for a signature itself and sends the signed line with
// plain ssh: `sshgate sign`, and the signer's own tools. The ssh configuration and
// the commands are those of docs/install-step-by-step.md, run as they stand there.
// sshd and ssh are real (sshd_fleet_linux_test.go).
package integration_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	sk "github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/signask"
	"github.com/karthikeyan5/sshgate/src/sigwire"
)

// guide is the one code block of the install guide that starts so.
func guide(t *testing.T, start string) string {
	t.Helper()
	text, err := os.ReadFile("../../docs/install-step-by-step.md")
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, block := range regexp.MustCompile("(?ms)^```[a-z]*\n(.*?)^```$").FindAllStringSubmatch(string(text), -1) {
		if strings.HasPrefix(block[1], start) {
			found = append(found, block[1])
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d code blocks of the guide start with %q, want 1", len(found), start)
	}
	return found[0]
}

// with is a text of the guide with this change in the place of its example, which
// must never run: the servers of these tests are this machine.
func with(t *testing.T, text, change string) string {
	t.Helper()
	const example = "systemctl restart nginx"
	if strings.Count(text, example) != 1 {
		t.Fatalf("the example isn't once in %q", text)
	}
	return strings.Replace(text, example, change, 1)
}

// laptop is a login with a shell and a home folder of its own, where ssh is set up as
// the guide says. An ssh-agent holds the owner's own key for the servers.
type laptop struct {
	*login
	home, etc, agentSocket string
}

func (l *login) laptop(servers map[string]*server) *laptop {
	l.t.Helper()
	short, err := os.MkdirTemp("", "age") // for the socket
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = os.RemoveAll(short) })
	p := &laptop{login: l, home: l.t.TempDir(), etc: l.t.TempDir(), agentSocket: filepath.Join(short, "a")}
	startService(l.t, "SSH_AUTH_SOCK", exec.Command("ssh-agent", "-D", "-a", p.agentSocket))
	config, block := "", guide(l.t, "Host web-1\n")
	for name, s := range servers {
		config += strings.NewReplacer("web-1.example.net", "127.0.0.1\n    Port "+strconv.Itoa(s.port), "web-1", name, "deploy", s.account).Replace(block)
		add := exec.Command("ssh-add", s.owner)
		add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+p.agentSocket)
		if out, err := add.CombinedOutput(); err != nil {
			l.t.Fatalf("ssh-add: %v\n%s", err, out)
		}
	}
	if err := errors.Join(os.Mkdir(filepath.Join(p.home, ".ssh"), 0o700), os.Symlink(filepath.Dir(l.root), filepath.Join(p.home, ".config")),
		os.WriteFile(filepath.Join(p.home, ".ssh", "config"), []byte(config), 0o600)); err != nil {
		l.t.Fatal(err)
	}
	return p
}

// typed is a line in the laptop's shell, which may wait for a person.
type typed struct {
	t        *testing.T
	line     string
	out, err output
	ended    chan int
}

func (p *laptop) types(line string, stdin ...string) *typed {
	p.t.Helper()
	account, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		p.t.Fatal(err)
	}
	command := onHost(p.t.Context(), p.etc, "/bin/sh", "-c", line)
	command.Env = append(command.Env, homeEnv+"="+p.home, "HOME="+account.HomeDir, "SSH_AUTH_SOCK="+p.agentSocket, "SSHGATE_SIGNER_SOCK="+p.signer.socketPath(),
		"PATH="+filepath.Dir(fleetProgram(p.t, "", "sshgate"))+":"+os.Getenv("PATH"))
	command.Dir = p.home
	c := &typed{t: p.t, line: line, ended: make(chan int, 1)}
	command.Stdin, command.Stdout, command.Stderr = strings.NewReader(strings.Join(stdin, "")), &c.out, &c.err
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGKILL) }
	command.WaitDelay = 5 * time.Second
	if err := command.Start(); err != nil {
		p.t.Fatal(err)
	}
	go func() {
		_ = command.Wait()
		c.ended <- command.ProcessState.ExitCode()
	}()
	return c
}

// wait requires this exit code, and the texts on stderr in this order.
func (c *typed) wait(exit int, texts ...string) ran {
	c.t.Helper()
	select {
	case code := <-c.ended:
		got := ran{c.out.String(), c.err.String(), code}
		if code != exit {
			c.t.Errorf("%s\ngave %+v, want exit %d", c.line, got, exit)
		}
		requireTexts(c.t, got.err, texts...)
		return got
	case <-time.After(60 * time.Second):
		c.t.Fatalf("%s\ndid not end; it printed:\n%s%s", c.line, &c.out, &c.err)
		return ran{}
	}
}

// goesOn is the command that `sshgate sign` prints for a request that was cut off,
// and its ticket.
func (r ran) goesOn(t *testing.T) (command, ticket string) {
	t.Helper()
	found := regexp.MustCompile(`(?i)go on with: (sshgate pickup (\S+).*)\n`).FindStringSubmatch(r.err)
	if found == nil {
		t.Fatalf("no command to go on with in %+v", r)
	}
	return found[1], found[2]
}

const (
	alreadyUsed = "gate: signature already used"
	takenBack   = "sshgate: this request was taken back. Don't ask again by yourself: ask the user.\n"
)

// asks starts the guide's command for a change.
func (p *laptop) asks(change string) *typed {
	p.t.Helper()
	return p.types(with(p.t, guide(p.t, "sshgate sign web-1"), change))
}

func TestAskPlainSSH(t *testing.T) {
	eachSigner(t, func(t *testing.T, signer fleetSigner) {
		web, db := newServer(t), newServer(t)
		l := newLogin(t, signer)
		l.hasServer("", "web-1", web)
		l.hasServer("", "db-1", db)
		l.enrolled("db-1", "web-1")
		p := l.laptop(map[string]*server{"web-1": web, "db-1": db})

		config := filepath.Join(p.home, ".ssh", "config")
		block := readOrEmpty(t, config)
		configure := func(text string) {
			t.Helper()
			if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Only this line of the block keeps the owner's key from passing the gate by.
		configure(strings.ReplaceAll(block, "    IdentitiesOnly yes\n", ""))
		p.types("ssh web-1 'touch past'").wait(0)
		requireFile(t, web.machine, web.account, "past", true)
		configure(block)
		const onlyOurs = "identityfile ~/.config/sshgate/ssh/sshgate_ed25519\n"
		check := guide(t, "ssh web-1\nssh -G web-1")
		checked := func(want string) {
			t.Helper()
			if got := p.types(check).wait(0); got.out != "SSHGATE_OK\n"+want {
				t.Errorf("got %+v, want SSHGATE_OK and %q", got, want)
			}
		}
		checked(onlyOurs)
		for general, want := range map[string]string{"Host *": onlyOurs + "identityfile ~/.ssh/mine\n", "Host * !web-1": onlyOurs} {
			configure(block + general + "\n    IdentityFile ~/.ssh/mine\n")
			checked(want)
		}

		// The agent reads, tries the change, sees how to ask, and asks.
		p.types("ssh web-1 'df -h'").wait(0)
		p.types("ssh web-1 'echo ran >> made'").wait(77, "gate: write commands require a SSHGATE_SIG prefix\n", "gate: nothing ran.",
			"A person must approve a change: see sshgate sign --help, or use request_signature of the signer's MCP.")
		requireFile(t, web.machine, web.account, "made", false)
		ready := guide(t, "sshgate sign web-1")
		indented := func(text string) string {
			return strings.ReplaceAll("\n"+strings.TrimSuffix(text, "\n"), "\n", "\n  ") + "\n"
		}
		requireTexts(t, p.types("sshgate sign --help").wait(0).out, indented(ready), indented(guide(t, "Host web-1\n")))
		asked := p.asks("echo ran >> made")
		card := nextCard(t, signer)
		requireTexts(t, card.text, "Asked by an agent that sends the command itself.", "within 15 min of your approval, and then runs once, within 60 s.")
		card.approve()
		first := asked.wait(0, "sshgate: asked. Waiting for human approval: a2_", ", web-1 ("+web.account+").\n", "sshgate: approved and signed. It can run once, until ")
		// The pick-up gives the same line again.
		again, _ := first.goesOn(t)
		p.types(again).wait(65, alreadyUsed)
		if got := web.file(web.account, "made"); got != "ran\n" {
			t.Errorf("the change ran %d times", strings.Count(got, "ran"))
		}

		// The line is good for one server, and brings its whole command with it.
		asked = p.types("sshgate sign web-1 --reason 'load new config' 'cat > fed'")
		nextCard(t, signer).approve()
		line := strings.TrimSuffix(asked.wait(0).out, "\n")
		p.types("ssh db-1 '"+line+"'").wait(65, "gate: ")
		p.types("ssh web-1 '"+line+" ; touch behind'", "unseen").wait(0)
		requireFile(t, web.machine, web.account, "fed", true)
		if fed := web.file(web.account, "fed"); fed != "" {
			t.Errorf("the command read %q from stdin", fed)
		}
		requireFile(t, web.machine, web.account, "behind", false)
		requireFile(t, db.machine, db.account, "*", false)

		// A signed line needs no read lease.
		l.leaseOn(web)
		p.types("ssh web-1 'echo bare'").wait(77).requireRefused(t, sigwire.GateDenyLeaseMissing)
		if got := p.types(guide(t, `ssh web-1 "$(sshgate lease`)).wait(0); !strings.HasPrefix(got.out, "Filesystem") {
			t.Errorf("the read with a lease: %+v", got)
		}
		asked = p.types(with(t, guide(t, "L=$(sshgate sign"), "touch scripted"))
		nextCard(t, signer).approve()
		asked.wait(0)
		requireFile(t, web.machine, web.account, "scripted", true)
	})
}

// In every case ssh never starts, and what was asked for doesn't run.
func TestAskWithoutASignature(t *testing.T) {
	eachSigner(t, func(t *testing.T, signer fleetSigner) {
		web := newServer(t)
		l := newLogin(t, signer)
		l.hasServer("", "web-1", web)
		l.enrolled("web-1")
		p := l.laptop(map[string]*server{"web-1": web})
		onlyAsk := func(change string) (goOn, ticket string) {
			t.Helper()
			return p.types("sshgate sign web-1 --reason 'load new config' --wait 0 '"+change+"' -- ssh web-1").
				wait(75, "sshgate: still waiting for human approval. Go on with: sshgate pickup ").goesOn(t)
		}
		cancel := func(ticket string, exit int, want string) {
			t.Helper()
			if got := p.types("sshgate cancel " + ticket).wait(exit); !strings.HasPrefix(got.out, want) {
				t.Errorf("cancel: %+v, want %q", got, want)
			}
		}
		before := len(web.rows())

		asked := p.asks("touch denied")
		nextCard(t, signer).deny()
		asked.wait(1, "sshgate: a person denied this. Don't ask again, also not in other words: ask the user.\n")

		goOn, ticket := onlyAsk("touch waiting")
		nextCard(t, signer)
		cancel(ticket, 0, "taken back. Nothing was signed.\n")
		requireNoCard(t, signer)
		p.types(goOn).wait(1, takenBack)

		goOn, ticket = onlyAsk("touch approved")
		nextCard(t, signer).approve()
		cancel(ticket, 0, "taken back. Nothing was signed.\n")
		p.types(goOn).wait(1, takenBack)

		if rows := web.rows()[before:]; len(rows) != 0 {
			t.Errorf("the gate was asked: %v", rows)
		}

		// After the pick-up it is too late, and the answer says so.
		asked = p.types("sshgate sign web-1 --reason 'load new config' 'touch late'")
		nextCard(t, signer).approve()
		line := asked.wait(0)
		_, ticket = line.goesOn(t)
		cancel(ticket, 1, "too late: it was picked up. The signed line can still run once, until ")
		p.types("ssh web-1 '" + strings.TrimSuffix(line.out, "\n") + "'").wait(0)

		// Still waiting is not the end.
		goOn, _ = onlyAsk("touch waited")
		nextCard(t, signer).approve()
		p.types(goOn).wait(0, "sshgate: approved and signed.")
		for file, want := range map[string]bool{"denied": false, "waiting": false, "approved": false, "late": true, "waited": true} {
			requireFile(t, web.machine, web.account, file, want)
		}
	})
}

// Nobody picks the signature up. The 15 minutes pass on the signer's clock, a
// stand-in (slc_pickup_test.go). The rest of the signer and sshgate are real.
func TestAskNotPickedUp(t *testing.T) {
	t.Parallel()
	entry := map[string]any{"name": "web-1", "account": "deploy", "read_only": false, "host": "127.0.0.1", "port": 22,
		"fingerprints": []string{"SHA256:" + strings.Repeat("A", 43)}, "enrolled_by": "telegram:42", "enrolled_at": time.Now().UTC()}
	data, err := json.Marshal(map[string]any{"version": 1, "on": true, "last": map[string]any{}, "servers": []any{entry}})
	list := filepath.Join(t.TempDir(), "server-list.json")
	if err := errors.Join(err, os.WriteFile(list, data, 0o600)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	rig := newSLCLocalRig(t, time.Now(), 0, 0, cancel, func(c *sk.Config) { c.ServerList = sk.LoadServerList(list, nil) })
	signer := rig.approvals.ApprovalClient
	r, _, err := signask.Ask(ctx, signer, "web-1", "touch late", "load new config")
	if err != nil {
		t.Fatal(err)
	}
	for approved := false; !approved; {
		now, err := signer.Wait(ctx, []string{r.Ticket.RequestID}, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		approved = ap.AskStatusOf(now[0]) == ap.AskApproved
	}
	rig.clock.Advance(15 * time.Minute)

	started := filepath.Join(t.TempDir(), "started")
	pickup := exec.Command(fleetProgram(t, "", "sshgate"), "pickup", r.Ticket.String(), "--", "touch", started)
	pickup.Env = append(os.Environ(), "SSHGATE_SIGNER_SOCK="+signer.SocketPath)
	out, err := pickup.CombinedOutput()
	want := regexp.MustCompile(`^sshgate: the approval of \d\d:\d\d UTC ran out before the pick-up\. Nothing was signed\. Ask again if it is still needed\.\n$`)
	if err == nil || pickup.ProcessState.ExitCode() != 1 || !want.Match(out) {
		t.Errorf("pickup: %v\n%s", err, out)
	}
	if _, err := os.Stat(started); err == nil {
		t.Error("the program after -- was started")
	}
}

// picksUp asks with the signer's tools and sends the line as the answer says.
func (p *laptop) picksUp(a *agent, web *server, file string) {
	p.t.Helper()
	asked := a.call("request_signature", map[string]any{"server": "web-1", "command": "echo ran >> " + file, "reason": "load new config"})
	ticket, _ := asked.written["ticket"].(string)
	if asked.failed || asked.written["status"] != "waiting" || ticket == "" {
		p.t.Fatalf("request_signature: %s%v", asked.text, asked.written)
	}
	waiting := a.start("pick_up_signature", map[string]any{"ticket": ticket})
	nextCard(p.t, p.signer).approve()
	signed := waiting.wait()
	line, _ := signed.written["line"].(string)
	next, _ := signed.written["next"].(string)
	if signed.written["status"] != "signed" || !strings.Contains(next, "ssh HOST 'LINE'") {
		p.t.Fatalf("pick_up_signature: %s%v", signed.text, signed.written)
	}
	send := strings.NewReplacer("HOST", "web-1", "LINE", line).Replace("ssh HOST 'LINE'")
	p.types(send).wait(0)
	p.types(send).wait(65, alreadyUsed)
	if got := web.file(web.account, file); got != "ran\n" {
		p.t.Errorf("%s has %q", file, got)
	}
}

// `sshgate-mcp --signer`, on the machine of the local signer.
func TestAskLocalTools(t *testing.T) {
	t.Parallel()
	web := newServer(t)
	l := newLogin(t, newLocalSigner(t, ""))
	l.hasServer("", "web-1", web)
	l.enrolled("web-1")
	l.laptop(map[string]*server{"web-1": web}).picksUp(l.agent("", "--signer"), web, "made")
}

// bearer sends an agent's key with each request.
type bearer string

func (key bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(key))
	return http.DefaultTransport.RoundTrip(r)
}

// POST /mcp of the hosted signer, with the SDK's client and with the guide's curl.
func TestAskHostedTools(t *testing.T) {
	t.Parallel()
	for _, program := range []string{"curl", "jq"} {
		if _, err := exec.LookPath(program); err != nil {
			strictFailOrSkip(t, "no %s on this machine", program)
		}
	}
	web := newServer(t)
	signer := newHostedSigner(t, "")
	l := newLogin(t, signer)
	l.hasServer("", "web-1", web)
	l.enrolled("web-1")
	p := l.laptop(map[string]*server{"web-1": web})
	made, err := exec.Command(fleetProgram(t, "", "sshgate-signer-server"), "--add-client", "ci-agent", "--client-owner", "laptop", "--for-agent", "--db", signer.path("state.db")).Output()
	key := strings.TrimSpace(string(made))
	if err != nil || !strings.HasPrefix(key, "sgm_") {
		t.Fatalf("a key for an agent: %v", err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "ask", Version: "1"}, nil).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: "http://" + signer.address + "/mcp", HTTPClient: &http.Client{Transport: bearer(key)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	p.picksUp(&agent{t: t, session: session}, web, "made")

	// The texts of the guide, with this signer's address.
	here := strings.NewReplacer("https://signer.example.com", "http://"+signer.address)
	p.types(guide(t, "(umask 077"), "Authorization: Bearer "+key+"\n").wait(0)
	if info, err := os.Stat(filepath.Join(l.root, "agent-key")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the key's file: %v %v", info, err)
	}
	ask := func(change string) (pickUp string) {
		t.Helper()
		var asked struct{ Status, Ticket string }
		answer := p.types(with(t, here.Replace(guide(t, "jq -n --arg server web-1")), change)).wait(0)
		if err := json.Unmarshal([]byte(answer.out), &asked); err != nil || asked.Status != "waiting" {
			t.Fatalf("asked: %v %+v", err, answer)
		}
		return strings.Replace(here.Replace(guide(t, "L=$(jq")), "<ticket>", asked.Ticket, 1)
	}
	pickUp := ask("echo ran >> curled")
	waiting := p.types(pickUp)
	nextCard(t, signer).approve()
	waiting.wait(0)
	p.types(pickUp).wait(65, alreadyUsed)
	if got := web.file(web.account, "curled"); got != "ran\n" {
		t.Errorf("the change ran %d times", strings.Count(got, "ran"))
	}

	refused := strings.Replace(with(t, here.Replace(guide(t, "jq -n --arg server web-1")), "touch unlisted"), "--arg server web-1", "--arg server web-9", 1)
	if got := p.types(refused).wait(0); !strings.Contains(got.out, "is not a name on the signer's list. Ask the user.") {
		t.Errorf("another server's name: %+v", got)
	}

	before := len(web.rows())
	pickUp = ask("touch denied")
	nextCard(t, signer).deny()
	p.types(pickUp).wait(5, `"status":"denied"`)
	if err := os.WriteFile(filepath.Join(l.root, "agent-key"), []byte("Authorization: Bearer sgm_wrong\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p.types(pickUp).wait(5, "error")
	if rows := web.rows()[before:]; len(rows) != 0 {
		t.Errorf("ssh was started without a signature: %v", rows)
	}
}
