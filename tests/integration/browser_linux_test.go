//go:build integration

// A real Chromium, driven as a person uses it: by the words on the page, with
// real mouse clicks and keys, and with a passkey in a virtual authenticator. The
// DevTools protocol goes over a pipe, so this needs only the standard library.
package integration_test

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// chromiumEnv names the browser, if it is none of the usual names in PATH.
const chromiumEnv = "SSHGATE_CHROMIUM"

func findChromium(t *testing.T) string {
	t.Helper()
	names := []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"}
	if named := os.Getenv(chromiumEnv); named != "" {
		names = []string{named}
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skipf("no Chromium here (tried %s); install one, or name it in %s", strings.Join(names, ", "), chromiumEnv)
	return ""
}

// chromium is one running browser.
type chromium struct {
	t    *testing.T
	pipe *os.File

	mu      sync.Mutex
	last    int
	answers map[int]chan devtoolsMessage
	tabs    map[string]*tab
	gone    chan struct{}
}

type devtoolsMessage struct {
	ID      int             `json:"id"`
	Method  string          `json:"method"`
	Session string          `json:"sessionId"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// startChromium starts a browser with an empty profile. It takes only the
// certificate with this key hash (base64 of SHA-256) without a known issuer.
func startChromium(t *testing.T, certificateKey string) *chromium {
	t.Helper()
	program := findChromium(t)
	commands, pipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	answers, printed, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := os.MkdirTemp("", "browser")
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(program, "--headless=new", "--remote-debugging-pipe", "--user-data-dir="+profile, "--no-first-run",
		"--no-default-browser-check", "--disable-gpu", "--disable-background-networking", "--disable-component-update", "--disable-sync",
		"--ignore-certificate-errors-spki-list="+certificateKey, "about:blank")
	command.ExtraFiles = []*os.File{commands, printed} // its descriptors 3 and 4
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	log := &output{}
	command.Stdout, command.Stderr = log, log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	_, _ = commands.Close(), printed.Close()
	b := &chromium{t: t, pipe: pipe, answers: map[int]chan devtoolsMessage{}, tabs: map[string]*tab{}, gone: make(chan struct{})}
	go b.read(answers)
	t.Cleanup(func() {
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		_ = command.Wait()
		<-b.gone
		_, _ = pipe.Close(), answers.Close()
		_ = os.RemoveAll(profile)
		if t.Failed() {
			t.Logf("chromium:\n%s", log)
		}
	})
	return b
}

func (b *chromium) read(answers *os.File) {
	defer close(b.gone)
	lines := bufio.NewReaderSize(answers, 1<<20)
	for {
		line, err := lines.ReadBytes(0)
		if err != nil {
			return
		}
		var message devtoolsMessage
		if json.Unmarshal(line[:len(line)-1], &message) != nil {
			continue
		}
		b.mu.Lock()
		if message.ID != 0 {
			if answer := b.answers[message.ID]; answer != nil {
				delete(b.answers, message.ID)
				answer <- message
			}
		} else if tab := b.tabs[message.Session]; tab != nil {
			tab.note(message)
		}
		b.mu.Unlock()
	}
}

// call sends one command and reads its result into the last argument, if there
// is one.
func (b *chromium) call(session, method string, params any, into ...any) error {
	if params == nil {
		params = struct{}{}
	}
	answer := make(chan devtoolsMessage, 1)
	b.mu.Lock()
	b.last++
	id := b.last
	b.answers[id] = answer
	message := map[string]any{"id": id, "method": method, "params": params}
	if session != "" {
		message["sessionId"] = session
	}
	line, err := json.Marshal(message)
	if err == nil {
		_, err = b.pipe.Write(append(line, 0))
	}
	b.mu.Unlock()
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	select {
	case got := <-answer:
		if got.Error != nil {
			return fmt.Errorf("%s: %s", method, got.Error.Message)
		}
		if len(into) == 1 {
			return json.Unmarshal(got.Result, into[0])
		}
		return nil
	case <-b.gone:
		return fmt.Errorf("%s: the browser has ended", method)
	case <-time.After(30 * time.Second):
		return fmt.Errorf("%s: no answer", method)
	}
}

// tab is one person's window: its own cookies and its own passkeys.
type tab struct {
	*chromium
	t       *testing.T
	session string
	origin  string
	device  string // the ID of the authenticator
	console []string
	refused []string // answers of the signer that are errors, "401 /path"
}

// newTab opens a window on the origin, with a fingerprint reader that has no
// passkey yet and says yes to every question.
func (b *chromium) newTab(t *testing.T, origin string) *tab {
	t.Helper()
	p := &tab{chromium: b, t: t, origin: origin}
	var context struct {
		ID string `json:"browserContextId"`
	}
	var target struct {
		ID string `json:"targetId"`
	}
	var attached struct {
		ID string `json:"sessionId"`
	}
	var device struct {
		ID string `json:"authenticatorId"`
	}
	err := b.call("", "Target.createBrowserContext", nil, &context)
	if err == nil {
		err = b.call("", "Target.createTarget", map[string]any{"url": "about:blank", "browserContextId": context.ID}, &target)
	}
	if err == nil {
		err = b.call("", "Target.attachToTarget", map[string]any{"targetId": target.ID, "flatten": true}, &attached)
	}
	if err != nil {
		t.Fatal(err)
	}
	p.session = attached.ID
	b.mu.Lock()
	b.tabs[p.session] = p
	b.mu.Unlock()
	for _, domain := range []string{"Page", "Runtime", "Log", "Network", "Audits", "WebAuthn"} {
		p.do(domain+".enable", nil)
	}
	p.do("WebAuthn.addVirtualAuthenticator", map[string]any{"options": map[string]any{"protocol": "ctap2", "transport": "internal",
		"hasResidentKey": true, "hasUserVerification": true, "isUserVerified": true, "automaticPresenceSimulation": true}}, &device)
	p.device = device.ID
	p.desktop()
	return p
}

// do sends one command to the tab, which must work.
func (p *tab) do(method string, params any, into ...any) {
	p.t.Helper()
	if err := p.call(p.session, method, params, into...); err != nil {
		p.t.Fatal(err)
	}
}

// note keeps what a developer would see in red. It runs under the lock.
func (p *tab) note(message devtoolsMessage) {
	switch message.Method {
	case "Runtime.exceptionThrown":
		p.console = append(p.console, "exception: "+string(message.Params))
	case "Runtime.consoleAPICalled":
		p.console = append(p.console, "console: "+string(message.Params))
	case "Audits.issueAdded":
		// The start page sends the person on without a click, which is no fault.
		if strings.Contains(string(message.Params), "NavigationEntryMarkedSkippable") {
			return
		}
		p.console = append(p.console, "issue: "+string(message.Params))
	case "Log.entryAdded":
		// An error status is here too; refused has it with its path.
		var entry struct {
			Entry struct{ Source, Level, Text, URL string }
		}
		if json.Unmarshal(message.Params, &entry) == nil && !strings.HasPrefix(entry.Entry.Text, "Failed to load resource: the server responded with a status of") {
			p.console = append(p.console, fmt.Sprintf("%s %s: %s %s", entry.Entry.Source, entry.Entry.Level, entry.Entry.Text, entry.Entry.URL))
		}
	case "Network.responseReceived":
		var received struct {
			Response struct {
				Status int
				URL    string
			}
		}
		if json.Unmarshal(message.Params, &received) == nil && received.Response.Status >= 400 {
			path, _, _ := strings.Cut(strings.TrimPrefix(received.Response.URL, p.origin), "?")
			p.refused = append(p.refused, fmt.Sprintf("%d %s", received.Response.Status, path))
		}
	}
}

// taken gives and forgets what the tab has noted.
func (p *tab) taken() (console, refused []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	console, refused, p.console, p.refused = p.console, p.refused, nil, nil
	return console, refused
}

func (p *tab) eval(expression string, into any) error {
	var got struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception *struct {
			Text      string `json:"text"`
			Exception struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	if err := p.call(p.session, "Runtime.evaluate", map[string]any{"expression": expression, "returnByValue": true, "awaitPromise": true}, &got); err != nil {
		return err
	}
	if got.Exception != nil {
		return errors.New(got.Exception.Text + " " + got.Exception.Exception.Description)
	}
	return json.Unmarshal(got.Result.Value, into)
}

// text is what a person can read on the page.
func (p *tab) text() string {
	var text string
	_ = p.eval("document.body ? document.body.innerText : ''", &text) // a page that still loads has none
	return text
}

// sees waits until all the texts are on the page.
func (p *tab) sees(texts ...string) string {
	p.t.Helper()
	var page string
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(30 * time.Millisecond) {
		page = p.text()
		missing := ""
		for _, text := range texts {
			if !strings.Contains(page, text) {
				missing = text
			}
		}
		if missing == "" {
			return page
		}
		if time.Now().After(deadline) {
			p.shot("failed")
			p.t.Fatalf("no %q on the page:\n%s", missing, page)
		}
	}
}

// open goes to a page, as typed into the address bar.
func (p *tab) open(path string) {
	p.t.Helper()
	p.do("Page.navigate", map[string]any{"url": p.origin + "/" + path})
	if path == "" {
		return // the signer sends the person on
	}
	eventually(p.t, "the page "+path, func() bool {
		var ready bool
		return p.eval("location.pathname.endsWith("+quoted("/"+strings.Split(path, "?")[0])+") && document.readyState === 'complete'", &ready) == nil && ready
	})
}

func quoted(text string) string {
	data, _ := json.Marshal(text)
	return string(data)
}

// findJS gives the middle of what a person would click for the words: a button
// or link with exactly this text, or the box under a label. With a place, it is
// the one in the smallest card that has these words too.
const findJS = `((words, place) => {
  const shown = (n) => n.checkVisibility() && n.getClientRects().length > 0;
  const near = (n) => {
    if (!place) return 1;
    for (let at = n.parentElement; at; at = at.parentElement) {
      if (at.matches('article,section,.card,.row') && at.innerText.includes(place)) return at.innerText.length;
    }
    return 0;
  };
  const found = [...document.querySelectorAll('button,a')].filter((n) => n.innerText.trim() === words)
    .concat([...document.querySelectorAll('label')].filter((n) => n.innerText.trim() === words).map((n) => n.control).filter(Boolean))
    .filter(shown).map((n) => [near(n), n]).filter((n) => n[0]).sort((a, b) => a[0] - b[0]);
  if (!found.length) return {why: 'is not there'};
  if (found.length > 1 && found[0][0] === found[1][0]) return {why: 'is there more than once'};
  const node = found[0][1];
  if (node.disabled) return {why: 'is disabled'};
  node.scrollIntoView({block: 'center', behavior: 'instant'});
  const box = node.getBoundingClientRect();
  const x = box.x + box.width / 2, y = box.y + box.height / 2;
  const top = document.elementFromPoint(x, y);
  if (!top || !(node === top || node.contains(top))) return {why: 'is covered'};
  window.missed = true;
  node.addEventListener('click', () => { window.missed = false; }, {once: true, capture: true});
  return {x, y};
})`

// click clicks the button, the link or the box with these words, in the card
// with the words of place, if there is one.
func (p *tab) click(words string, place ...string) {
	p.t.Helper()
	var at struct {
		X, Y float64
		Why  string
	}
	expression := findJS + "(" + quoted(words) + "," + quoted(append(place, "")[0]) + ")"
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(30 * time.Millisecond) {
		at.X, at.Why = 0, "is on a page that still loads"
		if err := p.eval(expression, &at); err == nil && at.X > 0 && p.press(at.X, at.Y) {
			return
		}
		if time.Now().After(deadline) {
			p.shot("failed")
			p.t.Fatalf("%q %s on the page:\n%s", words, at.Why, p.text())
		}
	}
}

// press clicks at this place. It says if the click has reached what findJS found
// there: a page that has only just come up can lose one.
func (p *tab) press(x, y float64) bool {
	p.t.Helper()
	for _, kind := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		event := map[string]any{"type": kind, "x": x, "y": y}
		if kind != "mouseMoved" {
			event["button"], event["clickCount"] = "left", 1
		}
		p.do("Input.dispatchMouseEvent", event)
	}
	var missed bool
	return p.eval("window.missed === true", &missed) != nil || !missed // a new page doesn't know
}

// buttonWorks says if the button with these words is there and can be clicked.
func (p *tab) buttonWorks(words string) bool {
	p.t.Helper()
	var at struct{ Why string }
	if err := p.eval(findJS+"("+quoted(words)+",'')", &at); err != nil {
		p.t.Fatal(err)
	}
	return at.Why == ""
}

// types puts the text into the box under this label.
func (p *tab) types(label, text string) {
	p.t.Helper()
	p.click(label)
	p.do("Input.insertText", map[string]any{"text": text})
}

func (p *tab) desktop() { p.size(1280, 800, false) }
func (p *tab) phone()   { p.size(390, 844, true) }

func (p *tab) size(width, height int, mobile bool) {
	p.t.Helper()
	scale := 1
	if mobile {
		scale = 2
	}
	p.do("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": height, "deviceScaleFactor": scale, "mobile": mobile})
}

// look takes a picture of the page in both sizes, if shotsEnv names a folder, and
// requires that nothing is wider than the screen.
func (p *tab) look(name string) {
	p.t.Helper()
	p.phone()
	p.fits(name, 390)
	p.shot(name + "-phone")
	p.desktop()
	p.fits(name, 1280)
	p.shot(name + "-desktop")
}

func (p *tab) fits(name string, width int) {
	p.t.Helper()
	var wide []string
	// A phone shows a page that is too wide in small, so its own width says nothing.
	// Text that runs out of its box counts too.
	if err := p.eval(fmt.Sprintf(`[...document.querySelectorAll('body *')].filter((n) => n.checkVisibility() && n.getBoundingClientRect().left + n.scrollWidth > %d + 1)
		.map((n) => n.tagName + ' ' + n.innerText.slice(0, 60))`, width), &wide); err != nil {
		p.t.Fatal(err)
	}
	if len(wide) != 0 {
		p.t.Errorf("%s: wider than the screen: %q", name, wide)
	}
}

// shotsEnv names a folder for pictures of the pages.
const shotsEnv = "SSHGATE_BROWSER_SHOTS"

func (p *tab) shot(name string) { p.t.Helper(); p.picture(name, true) }

// shotOfScreen is what the person sees without scrolling.
func (p *tab) shotOfScreen(name string) { p.t.Helper(); p.picture(name, false) }

func (p *tab) picture(name string, whole bool) {
	p.t.Helper()
	folder := os.Getenv(shotsEnv)
	if folder == "" {
		return
	}
	var page struct {
		Size struct{ Width, Height float64 } `json:"cssContentSize"`
	}
	var picture struct{ Data string }
	err := p.call(p.session, "Page.getLayoutMetrics", nil, &page)
	if err == nil {
		how := map[string]any{}
		if whole {
			how = map[string]any{"captureBeyondViewport": true, "clip": map[string]any{"x": 0, "y": 0, "width": page.Size.Width, "height": page.Size.Height, "scale": 1}}
		}
		err = p.call(p.session, "Page.captureScreenshot", how, &picture)
	}
	data, decodeErr := base64.StdEncoding.DecodeString(picture.Data)
	if err = errors.Join(err, decodeErr); err == nil {
		err = os.WriteFile(filepath.Join(folder, name+".png"), data, 0o600)
	}
	if err != nil {
		p.t.Errorf("take a picture of %s: %v", name, err)
	}
}
