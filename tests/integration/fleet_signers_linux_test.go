//go:build integration

package integration_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	tg "github.com/go-telegram-bot-api/telegram-bot-api/v5"
	"github.com/pquerna/otp/totp"

	"github.com/karthikeyan5/sshgate/pkg/signerkit"
	ap "github.com/karthikeyan5/sshgate/src/approvalplan"
	"github.com/karthikeyan5/sshgate/src/approvalreview"
	"github.com/karthikeyan5/sshgate/tests/journey/faketg"
)

// fleetSigner is a running signer and the person who decides there.
type fleetSigner interface {
	start(version string) // "" is this tree, the others are in fleetVersions
	stop()
	socketPath() string
	publicKey() []byte
	// open are the requests that wait for the person, oldest first.
	open() []*card
	// remove takes a server off the list and gives what the person is told.
	remove(name string) string
	list() signerList
}

// signerList is the signer's list as the person sees it.
type signerList struct {
	checks bool
	names  []string // in the order of the alphabet
}

func requireList(t *testing.T, s fleetSigner, checks bool, names ...string) {
	t.Helper()
	slices.Sort(names)
	if got := s.list(); got.checks != checks || !slices.Equal(got.names, names) {
		t.Errorf("the signer checks names: %t, and lists %q; want %t and %q", got.checks, got.names, checks, names)
	}
}

// card is one request as the person sees it.
type card struct {
	id      string
	opening string // what stands beside the buttons
	text    string // all of it
	button  string // the words on Approve
	// decide gives what the person is told about the decision. The person may
	// have had the card on the screen for a while.
	decide func(approve bool) (answer string)
}

func (c *card) approve() string { return c.decide(true) }
func (c *card) deny() string    { return c.decide(false) }

// requireCard requires the lines beside the buttons, in this order, and the
// words on Approve.
func (c *card) requireCard(t *testing.T, button string, lines ...string) *card {
	t.Helper()
	if c.button != button {
		t.Errorf("Approve reads %q, want %q", c.button, button)
	}
	requireTexts(t, c.opening, lines...)
	return c
}

// nextCard waits for the only open request.
func nextCard(t *testing.T, s fleetSigner) *card {
	t.Helper()
	return nextCards(t, s, 1)[0]
}

func nextCards(t *testing.T, s fleetSigner, count int) []*card {
	t.Helper()
	var cards []*card
	eventually(t, fmt.Sprintf("%d open requests", count), func() bool { cards = s.open(); return len(cards) == count })
	return cards
}

func requireNoCard(t *testing.T, s fleetSigner) {
	t.Helper()
	eventually(t, "no open requests", func() bool { return len(s.open()) == 0 })
}

// eachSigner runs test with the local and with the hosted signer.
func eachSigner(t *testing.T, test func(t *testing.T, s fleetSigner)) {
	t.Helper()
	eachSignerOf(t, "", test)
}

// eachSignerOf does so with signers that this version has set up and started.
func eachSignerOf(t *testing.T, version string, test func(t *testing.T, s fleetSigner)) {
	t.Helper()
	t.Parallel()
	t.Run("local", func(t *testing.T) { t.Parallel(); test(t, newLocalSigner(t, version)) })
	t.Run("hosted", func(t *testing.T) { t.Parallel(); test(t, newHostedSigner(t, version)) })
}

// signerFiles are the files that a signer and its login keep between starts.
type signerFiles struct {
	t         *testing.T
	directory string
	socket    string
}

func newSignerFiles(t *testing.T) signerFiles {
	t.Helper()
	// A socket path has room for about 100 bytes, less than a test's TempDir.
	short, err := os.MkdirTemp("", "sig")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	f := signerFiles{t, t.TempDir(), filepath.Join(short, "s")}
	if err := signerkit.GenerateKeyPair(f.path("signing.key"), f.path("signing.pub")); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f signerFiles) path(name string) string { return filepath.Join(f.directory, name) }
func (f signerFiles) socketPath() string      { return f.socket }
func (f signerFiles) publicKey() []byte       { return []byte(readOrEmpty(f.t, f.path("signing.pub"))) }

func (f signerFiles) write(name, content string) {
	f.t.Helper()
	if err := os.WriteFile(f.path(name), []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// startDaemon starts the signer daemon of the login's machine.
func (f signerFiles) startDaemon(version, backend string, environment ...string) *service {
	f.t.Helper()
	f.write("signer.toml", fmt.Sprintf("[paths]\nkey = %q\npubkey = %q\naudit_log = %q\nsocket = %q\n[backend]\n%s",
		f.path("daemon.key"), f.path("daemon.pub"), f.path("audit.jsonl"), f.socket, backend))
	command := exec.Command(fleetProgram(f.t, version, "sshgate-signer-telegram"), "--config", f.path("signer.toml"))
	command.Env = append(os.Environ(), environment...)
	return startService(f.t, "ready (socket=", command)
}

// --- The local signer ---------------------------------------------------------------

const telegramOwner = 4242

type localSigner struct {
	signerFiles
	telegram *faketg.Service
	url      string
	ai       string // the lines of its AI provider, if it has one
	daemon   *service
	decided  map[int]bool // message IDs already tapped; the button-clearing edit may still be in flight
}

func newLocalSigner(t *testing.T, version string) *localSigner {
	t.Helper()
	s := &localSigner{signerFiles: newSignerFiles(t), telegram: faketg.New(telegramOwner), decided: map[int]bool{}}
	server := httptest.NewServer(http.HandlerFunc(s.telegram.API))
	t.Cleanup(server.Close)
	s.url = server.URL
	for _, name := range []string{"key", "pub"} {
		if err := os.Rename(s.path("signing."+name), s.path("daemon."+name)); err != nil {
			t.Fatal(err)
		}
	}
	s.write("token", "7777:"+strings.Repeat("a", 35))
	s.start(version)
	s.telegram.Say("/start")
	eventually(t, "the link to the chat", func() bool { return readOrEmpty(t, s.path("chat.json")) != "" })
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("requests that Telegram refuses: %q", s.telegram.Failures())
		}
	})
	return s
}

func (s *localSigner) publicKey() []byte { return []byte(readOrEmpty(s.t, s.path("daemon.pub"))) }
func (s *localSigner) stop()             { s.daemon.stop() }

func (s *localSigner) start(version string) {
	s.t.Helper()
	s.daemon = s.startDaemon(version, fmt.Sprintf("type = \"telegram\"\n[backend.telegram]\ntoken_path = %q\nallowed_user_id = %d\nchatstore_path = %q\n%s",
		s.path("token"), telegramOwner, s.path("chat.json"), s.ai), "SSHGATE_TELEGRAM_API_URL="+s.url)
}

// buttonOf is the first button of the message that starts so.
func buttonOf(m tg.Message, start string) string {
	if m.ReplyMarkup != nil {
		for _, button := range slices.Concat(m.ReplyMarkup.InlineKeyboard...) {
			if strings.HasPrefix(button.Text, start) {
				return button.Text
			}
		}
	}
	return ""
}

func (s *localSigner) open() []*card {
	var cards []*card
	var before []string
	for _, m := range s.telegram.Messages() {
		if s.decided[m.MessageID] {
			before = nil
			continue
		}
		before = append(before, m.Text)
		approve, deny := buttonOf(m, ap.GlyphCheck), buttonOf(m, approvalreview.DenyLabel)
		if approve == "" || deny == "" {
			continue // a part of the text, or a card that only offers Deny while the signer still prepares it
		}
		cards = append(cards, &card{id: fmt.Sprint(m.MessageID), opening: m.Text, text: strings.Join(before, "\n"), button: approve, decide: func(yes bool) string {
			s.t.Helper()
			label := deny
			if yes {
				label = approve
			}
			answer := s.tap(m, label)
			s.decided[m.MessageID] = true
			return answer
		}})
		before = nil
	}
	return cards
}

func (s *localSigner) tap(m tg.Message, label string) (answer string) {
	s.t.Helper()
	id, err := s.telegram.Tap(m, label)
	if err != nil {
		s.t.Fatal(err)
	}
	eventually(s.t, "the answer to the tap on "+label, func() (ok bool) { answer, ok = s.telegram.Answer(id); return ok })
	return answer
}

// ask sends a command and waits for the messages that come after it. A new
// signer refuses commands that arrive with its first poll as redelivered, so
// ask sends the command again then.
func (s *localSigner) ask(command string, enough func([]tg.Message) bool) []tg.Message {
	s.t.Helper()
	last := 0
	if all := s.telegram.Messages(); len(all) > 0 {
		last = all[len(all)-1].MessageID
	}
	s.telegram.Say(command)
	var answer []tg.Message
	eventually(s.t, "the answer to "+command, func() bool {
		answer = slices.DeleteFunc(s.telegram.Messages(), func(m tg.Message) bool { return m.MessageID <= last })
		if len(answer) == 0 {
			return false
		}
		if slices.ContainsFunc(answer, func(m tg.Message) bool { return m.Text == "command refused: redelivered" }) {
			last = answer[len(answer)-1].MessageID
			s.telegram.Say(command)
			return false
		}
		return enough(answer)
	})
	return answer
}

func (s *localSigner) remove(name string) string {
	s.t.Helper()
	offer := s.ask("/servers "+name, func(answer []tg.Message) bool { return buttonOf(answer[0], "Remove "+name) != "" })[0]
	return offer.Text + "\n" + s.tap(offer, "Remove "+name)
}

var listedServer = regexp.MustCompile(`(?m)^(\S+) · `)

func (s *localSigner) list() (list signerList) {
	s.t.Helper()
	s.ask("/servers", func(answer []tg.Message) bool {
		var text strings.Builder
		for _, m := range answer {
			text.WriteString(m.Text + "\n")
		}
		list = signerList{checks: strings.HasPrefix(text.String(), "Server names are checked."), names: []string{}}
		for _, found := range listedServer.FindAllStringSubmatch(text.String(), -1) {
			list.names = append(list.names, found[1])
		}
		return strings.Contains(text.String(), fmt.Sprintf("On the list: %d.", len(list.names))) || strings.Contains(text.String(), "The list is empty.")
	})
	slices.Sort(list.names)
	return list
}

// --- The hosted signer ----------------------------------------------------------------

const operator = "operator"

type hostedSigner struct {
	signerFiles
	address        string
	person         *http.Client
	server, daemon *service
}

func newHostedSigner(t *testing.T, version string) *hostedSigner {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &hostedSigner{signerFiles: newSignerFiles(t), address: free.Addr().String()}
	_ = free.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	s.person = &http.Client{Jar: jar}
	// The daemon has a key of its own, which signs nothing for the servers.
	if err := signerkit.GenerateKeyPair(s.path("daemon.key"), s.path("daemon.pub")); err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	s.write("api-key", base64.StdEncoding.EncodeToString(secret[:])+"\n")
	// The laptop belongs to a person of its name, whose own approval wouldn't count.
	for _, name := range []string{"laptop", operator} {
		bootstrap := exec.Command(fleetProgram(t, version, "sshgate-signer-server"), "--bootstrap-operator", name, "--bootstrap-output-file", s.path(name+".txt"),
			"--db", s.path("state.db"), "--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com")
		if out, err := bootstrap.CombinedOutput(); err != nil {
			t.Fatalf("make the operator %s: %v\n%s", name, err, out)
		}
	}
	s.start(version)
	return s
}

func (s *hostedSigner) stop() { s.daemon.stop(); s.server.stop() }

func (s *hostedSigner) start(version string) {
	s.t.Helper()
	s.server = startService(s.t, "listening on ", exec.Command(fleetProgram(s.t, version, "sshgate-signer-server"), "--ui", "--addr", s.address,
		"--secure-cookie=false", "--assist-timeout=50ms", "--db", s.path("state.db"), "--api-key-file", s.path("api-key"), "--signing-key-file", s.path("signing.key"),
		"--rp-id", "signer.example.com", "--rp-origin", "https://signer.example.com", "--machine-client-id", "laptop"))
	s.daemon = s.startDaemon(version, fmt.Sprintf("type = \"hosted\"\n[backend.hosted]\nbase_url = \"http://%s\"\napi_key_file = %q\nclient_id = \"laptop\"\n",
		s.address, s.path("api-key")))
}

func (s *hostedSigner) do(client *http.Client, method, path string, header http.Header, body any) (int, string) {
	s.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		s.t.Fatal(err)
	}
	request, err := http.NewRequest(method, "http://"+s.address+path, bytes.NewReader(data))
	if err != nil {
		s.t.Fatal(err)
	}
	request.Header = header
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return response.StatusCode, string(answer)
}

// page is one request of the person's browser.
func (s *hostedSigner) page(method, path string, body any) (int, string) {
	s.t.Helper()
	origin := http.Header{"Origin": {"https://signer.example.com"}}
	status, answer := s.do(s.person, method, path, origin, body)
	if status != http.StatusUnauthorized {
		return status, answer
	}
	secret := regexp.MustCompile(`totp_secret=(\S+)`).FindStringSubmatch(readOrEmpty(s.t, s.path(operator+".txt")))
	code, err := totp.GenerateCode(secret[1], time.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	if status, answer := s.do(s.person, "POST", "/auth/login", origin, map[string]string{"username": operator, "totp_code": code}); status != http.StatusOK {
		s.t.Fatalf("sign in: %d %s", status, answer)
	}
	return s.do(s.person, method, path, origin, body)
}

// machine is one request with the laptop's key, as a program older than the
// approval plane sends it.
func (s *hostedSigner) machine(method, path string, body any) (int, string) {
	s.t.Helper()
	return s.do(http.DefaultClient, method, path, http.Header{"Authorization": {"Bearer " + strings.TrimSpace(readOrEmpty(s.t, s.path("api-key")))}}, body)
}

func (s *hostedSigner) get(path string, into any) {
	s.t.Helper()
	status, answer := s.page("GET", path, nil)
	if status != http.StatusOK || json.Unmarshal([]byte(answer), into) != nil {
		s.t.Fatalf("GET %s: %d %s", path, status, answer)
	}
}

func (s *hostedSigner) open() []*card {
	s.t.Helper()
	var pending struct {
		V1 []struct {
			ID string `json:"request_id"`
		} `json:"pending"`
		V2 []struct {
			Handle string `json:"record_handle"`
		} `json:"v2_pending"`
	}
	s.get("/ui/pending", &pending)
	var paths []string
	for _, request := range pending.V2 {
		paths = append(paths, "/ui/v2/request/"+request.Handle)
	}
	for _, request := range pending.V1 {
		paths = append(paths, "/ui/request/"+request.ID)
	}
	var cards []*card
	for _, path := range paths {
		var view struct {
			Review     *approvalreview.View `json:"review"`
			PickupText string               `json:"pickup_text"`
			Vote       struct {
				Challenge string   `json:"challenge"`
				Actions   []string `json:"allowed_actions"`
			} `json:"vote_challenge"`
		}
		s.get(path, &view)
		if !slices.Contains(view.Vote.Actions, "approve") {
			continue // the signer still prepares the page
		}
		v1 := strings.HasPrefix(path, "/ui/request/")
		c := &card{id: path, decide: func(approve bool) string {
			s.t.Helper()
			action := "/deny"
			if approve {
				action = "/approve"
			}
			if !v1 {
				status, answer := s.page("POST", path+action, map[string]string{"challenge": view.Vote.Challenge})
				return fmt.Sprintf("%d %s", status, answer)
			}
			var status int
			var answer string
			eventually(s.t, "the vote on "+path, func() bool {
				status, answer = s.page("POST", path+action, map[string]string{"challenge": view.Vote.Challenge})
				// The v1 audit writer takes one entry at a time.
				if status == http.StatusInternalServerError && (strings.Contains(answer, "audit call") || strings.Contains(answer, "submit vote")) {
					s.t.Logf("retrying %s%s after %d %s", path, action, status, strings.TrimSpace(answer))
					return false
				}
				return true
			})
			return fmt.Sprintf("%d %s", status, answer)
		}}
		if view.Review != nil {
			lines := slices.Concat(view.Review.Headlines, view.Review.Closing)
			c.opening, c.button = strings.Join(lines, "\n"), view.Review.ApproveLabel
			for _, item := range view.Review.Items {
				lines = append(append(append(lines, item.Heading), item.Notes...), item.Text)
			}
			lines = append(lines, view.PickupText)
			c.text = strings.Join(lines, "\n")
		}
		cards = append(cards, c)
	}
	return cards
}

type hostedList struct {
	Checks   bool             `json:"checks"`
	Revision int64            `json:"revision"`
	Servers  []ap.ServerEntry `json:"servers"`
}

func (s *hostedSigner) remove(name string) string {
	s.t.Helper()
	var now hostedList
	s.get("/ui/servers", &now)
	status, answer := s.page("POST", "/ui/servers/"+name+"/remove", map[string]int64{"revision": now.Revision})
	if status != http.StatusOK {
		s.t.Fatalf("remove %s: %d %s", name, status, answer)
	}
	return answer
}

func (s *hostedSigner) list() signerList {
	s.t.Helper()
	var now hostedList
	s.get("/ui/servers", &now)
	list := signerList{now.Checks, []string{}}
	for _, server := range now.Servers {
		list.names = append(list.names, server.Name)
	}
	slices.Sort(list.names)
	return list
}
