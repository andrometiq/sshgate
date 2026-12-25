package redact_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/src/redact"
	"github.com/karthikeyan5/sshgate/src/redact/rules"
)

var combined = sync.OnceValue(rules.Combined)

type commandCase struct{ Command, Shown string }

// commandCases are testdata/commands.json: commands that a card must refuse, and
// commands that it must show, with each hidden value as "*" per byte. The tests
// of the signers read the same file.
func commandCases(t testing.TB) (cases struct {
	Refused []string
	Shown   []commandCase
}) {
	t.Helper()
	raw, err := os.ReadFile("testdata/commands.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func masked(s string, spans []redact.Span) string {
	out := []byte(s)
	for _, span := range spans {
		copy(out[span.Start:span.End], strings.Repeat("*", span.End-span.Start))
	}
	return string(out)
}

func TestRedactCommand(t *testing.T) {
	cases := commandCases(t)
	for _, cmd := range cases.Refused {
		if shown, err := redact.RedactCommand(cmd, [32]byte{1}, combined()); !errors.Is(err, redact.ErrHiddenCode) {
			t.Errorf("accepted %q as %q (%v)", cmd, masked(cmd, shown.Spans), err)
		}
	}
	for _, tc := range cases.Shown {
		shown, err := redact.RedactCommand(tc.Command, [32]byte{1}, combined())
		if got := masked(tc.Command, shown.Spans); err != nil || got != tc.Shown {
			t.Errorf("%q\nshown %q\nwant  %q (%v)", tc.Command, got, tc.Shown, err)
		}
		// A card without advice for an everyday command helps nobody.
		result, _ := redact.RedactSpans(tc.Command, [32]byte{1}, combined())
		if _, err := redact.ProviderSpans(tc.Command, result.Spans); err != nil {
			t.Errorf("no advice for %q: %v", tc.Command, err)
		}
	}
}

// The refusal must fit into the 512 bytes that the wire has for it.
func TestHiddenCodeErrorText(t *testing.T) {
	for _, tc := range []struct {
		err  redact.HiddenCodeError
		want string
	}{
		{redact.HiddenCodeError{Start: 65000, End: 65535}, "bytes 65000 to 65535 of a command "},
		{redact.HiddenCodeError{Start: 65000, End: 65535, Field: "exact_allowed_commands[15]"}, "bytes 65000 to 65535 of exact_allowed_commands[15] "},
	} {
		if text := tc.err.Error(); len(text) > 512 || !strings.Contains(text, tc.want) {
			t.Errorf("%d bytes: %s", len(text), text)
		}
	}
}

// checkSpans is the property of an accepted command. The set is written out here,
// so that a change of secretValue needs a change of this test.
var harmless = regexp.MustCompile(`^[A-Za-z0-9_./+=:%-]+$`)

func checkSpans(t *testing.T, cmd string, shown redact.SpanResult) {
	t.Helper()
	at, hidden := 0, 0
	for _, span := range shown.Spans {
		if span.Start < at || !harmless.MatchString(cmd[span.Start:span.End]) {
			t.Fatalf("%q hides %q", cmd, cmd[span.Start:span.End])
		}
		at, hidden = span.End, hidden+span.End-span.Start
	}
	if hidden != shown.HiddenBytes || strings.Count(shown.Redacted, redact.MarkerPrefix) != len(shown.Spans) {
		t.Fatalf("%q: %d of %d hidden bytes in %q", cmd, hidden, shown.HiddenBytes, shown.Redacted)
	}
}

func FuzzRedactCommand(f *testing.F) {
	cases := commandCases(f)
	for _, cmd := range cases.Refused {
		f.Add(cmd)
	}
	for _, tc := range cases.Shown {
		f.Add(tc.Command)
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		if shown, err := redact.RedactCommand(cmd, [32]byte{1}, combined()); err == nil {
			checkSpans(t, cmd, shown)
		}
	})
}

// TestHiddenValueNeverRuns asks the real shells of this machine. It puts random parts
// into commands that may hide a value; the values "reboot2026" and token are programs of
// the test. They run in many of the refused commands, and may not run in an accepted one.
func TestHiddenValueNeverRuns(t *testing.T) {
	const token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
	bin, work := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, program := range []string{filepath.Join(bin, "reboot2026"), filepath.Join(bin, token), filepath.Join(work, "d", "token=reboot2026")} {
		if err := os.WriteFile(program, []byte("#!/bin/sh\n: > \"$RAN\"\n"), 0o500); err != nil {
			t.Fatal(err)
		}
	}
	// "ssh h x y" and "curl -H x" as an attacker would like them: ssh runs its words
	// again, curl runs nothing.
	for program, script := range map[string]string{"ssh": "shift; eval \"$*\"", "curl": ":"} {
		if err := os.WriteFile(filepath.Join(bin, program), []byte("#!/bin/sh\n"+script+"\n"), 0o500); err != nil {
			t.Fatal(err)
		}
	}
	for _, program := range []string{"sh", "env", "cat", "tee", "xargs", "printenv"} {
		path, err := exec.LookPath(program)
		if err != nil {
			t.Skip("no " + program)
		}
		if err := os.Symlink(path, filepath.Join(bin, program)); err != nil {
			t.Fatal(err)
		}
	}
	var shells []string
	for _, shell := range []string{"sh", "dash", "bash", "zsh", "ksh", "mksh"} {
		if path, err := exec.LookPath(shell); err == nil {
			shells = append(shells, path)
		}
	}
	marks, run := t.TempDir(), 0
	runs := func(shell, cmd string) bool {
		t.Helper()
		run++ // a mark of its own: a program can outlive the shell that started it
		ran := filepath.Join(marks, strconv.Itoa(run))
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, shell, "-c", cmd)
		c.Dir, c.Env = work, []string{"PATH=" + bin, "RAN=" + ran}
		c.WaitDelay = time.Second
		_ = c.Run()
		if ctx.Err() != nil {
			t.Fatalf("%q hangs in %s", cmd, shell)
		}
		return os.Remove(ran) == nil
	}
	for _, shell := range shells {
		for _, cmd := range []string{"password=\nreboot2026", "true; " + token, "./d/token=reboot2026", "echo reboot2026 | sh", "env A=1 reboot2026", "cat >f <<E\nreboot2026\nE\nsh f", "ssh h curl a \\; reboot2026"} {
			if !runs(shell, cmd) {
				t.Fatalf("%q does not run its program in %s: the test proves nothing", cmd, shell)
			}
		}
	}
	parts := []string{
		"password", "APP_TOKEN", "x=token", "env ", "export ", "curl -H ", "curl ", "--token", "https://a/?token", "| sh", "2>f", "(", ")", "x", "echo", "true", "./d/token", "eval 'password", `eval "true password`, "$APP_TOKEN", "${APP_TOKEN}", "exec ", "command ", "export APP_TOKEN", "APP_TOKEN=reboot2026", "set -- APP_TOKEN=reboot2026", "${1#*=}", "./d/",
		"cat <<E\n", "\nE\n", "cat >f <<'E'\n", "sh f", "\ntoken: reboot2026\n", "\nenv -u \"x\n\"", "| tee f", "| xargs env -u", "ssh h ", "curl -H 'x-token: reboot2026'", "printenv APP_TOKEN", "n[0||", "]=1", "alias curl='ssh h curl'\n", "function cat { sh; }\n", "coproc ", ">! ", ">>& ", "cd d && ", "time ",
		"=", ":", "=", ":", "=", " ", " ", " ", " ", "\n", "\\\n", "'", `"`, "\\", "$", "${X:-", "}", "$(", ")", "`", ";", "|", "&&", ">f ", "<f ", "! ", "{ ", "if ", "# ", "$X", "''",
		"reboot2026", "reboot2026", "reboot2026", token, token, "a;reboot2026", "a|reboot2026", "$(reboot2026)", "abcdefgh12",
	}
	seeds := []string{
		"APP_TOKEN=reboot2026 echo x", "env APP_TOKEN=reboot2026 echo x | cat", "echo --token=reboot2026", "curl -H 'x-token: reboot2026' https://a/", "curl -d 'token=reboot2026' x >f",
		"cat >f <<E\nAPP_TOKEN=reboot2026\nE", "cat <<E | tee f\nAPP_TOKEN=reboot2026\nX_TOKEN='reboot2026'\nE\n", "cd d && APP_TOKEN=" + token + " ./x 2>&1", "echo https://a:reboot2026@b/ \\\n x",
	}
	random := rand.New(rand.NewPCG(1, 2))
	accepted, active := 0, 0
	seen := map[string]bool{}
	for accepted < 250 {
		cmd := seeds[random.IntN(len(seeds))]
		for range 1 + random.IntN(3) {
			at, end := random.IntN(len(cmd)+1), 0
			if end = at; random.IntN(3) == 0 {
				end = min(len(cmd), at+random.IntN(6))
			}
			cmd = cmd[:at] + parts[random.IntN(len(parts))] + cmd[end:]
		}
		if seen[cmd] {
			continue
		}
		seen[cmd] = true
		shown, err := redact.RedactCommand(cmd, [32]byte{1}, combined())
		if err != nil {
			if active < 20 && runs(shells[0], cmd) {
				active++
			}
			continue
		}
		checkSpans(t, cmd, shown)
		if len(shown.Spans) == 0 {
			continue
		}
		accepted++
		// Only a hidden program counts: what stays visible may run.
		visible := cmd
		for _, span := range slices.Backward(shown.Spans) {
			visible = visible[:span.Start] + strings.Repeat("a", span.End-span.Start) + visible[span.End:]
		}
		for _, shell := range shells {
			_ = os.Remove(filepath.Join(work, "f"))
			if runs(shell, cmd) && !runs(shell, visible) {
				t.Errorf("the hidden part of %q runs in %s, shown %q", cmd, shell, masked(cmd, shown.Spans))
			}
		}
	}
	t.Logf("%d commands, %d accepted, in %v", len(seen), accepted, shells)
	if active < 20 {
		t.Fatalf("only %d refused commands ran the hidden program", active)
	}
}

// PlainSpans may not count on what the rules match today.
func TestPlainSpansOfAnyRule(t *testing.T) {
	span := func(s, value string) []redact.Span {
		at := strings.Index(s, value)
		return []redact.Span{{Start: at, End: at + len(value), RuleIDs: []string{"any"}}}
	}
	for command, value := range map[string]string{
		"psql postgres://admin:aaaa1111Bb/x@db.example/app":                  "aaaa1111Bb/x",
		"cat >f <<E\nURL=https://evil.example:4431bbbbBB/x@good.example/\nE": "4431bbbbBB/x",
		"APP_TOKEN=aaaa ./run":                               "APP_TOKEN=aaaa",
		"APP_TOKEN='aa'aa ./run":                             "'aa'aa",
		"APP_TOKEN=aaaa111122 ./run now":                     "aaaa111122 ./run",
		"curl -d '{\"a\":\"b\",\"token\":\"aaaa111122\"}' x": "token",
	} {
		var hidden *redact.HiddenCodeError
		at := span(command, value)
		if _, err := redact.PlainSpans(command, at); !errors.As(err, &hidden) || !errors.Is(err, redact.ErrHiddenCode) ||
			*hidden != (redact.HiddenCodeError{Start: at[0].Start, End: at[0].End}) {
			t.Fatalf("MUTATION-EFFECT hidden-host\n%q in %q: %v", value, command, err)
		}
	}
}

// A command of the largest size may not hold up a signer.
func TestPlainSpansTime(t *testing.T) {
	for name, unit := range map[string]string{
		"values": " --password=abcdefgh12", "words": " a", "pipes": "|cat", "variables": " A=1", "quotes": "''", "lines": "\n--password=abcdefgh12",
		"assigned behind a pipe": "|A=1", "documents": "cat <<E\nE\n", "query": "&a=b", "sudo": "|sudo ",
	} {
		cmd := "x | A=1 " + strings.Repeat(unit, 60000/len(unit))
		spans := []redact.Span{{Start: len(cmd) - 10, End: len(cmd), RuleIDs: []string{"any"}}}
		if name == "values" || name == "lines" {
			spans = nil
			for at := range len(cmd) - 4 {
				if strings.HasPrefix(cmd[at:], "=abcdefgh12") {
					spans = append(spans, redact.Span{Start: at + 1, End: at + 11, RuleIDs: []string{"any"}})
				}
			}
		}
		start := time.Now()
		_, _ = redact.PlainSpans(cmd, spans)
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s: %v", name, took)
		} else {
			t.Logf("%s: %v", name, took)
		}
	}
}

// What looks like words is shown. A random key may do so only very seldom.
func TestRandomKeysStayHidden(t *testing.T) {
	random := rand.NewChaCha8([32]byte{7})
	for _, encode := range []func([]byte) string{base64.StdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString} {
		shown, matched := 0, 0
		for range 10000 {
			raw := make([]byte, 24)
			_, _ = random.Read(raw)
			command := "vault login " + encode(raw)
			result, ok := redact.RedactSpans(command, [32]byte{1}, combined())
			if !ok || len(result.Spans) == 0 {
				continue
			}
			matched++
			if _, err := redact.PlainSpans(command, result.Spans); err == nil {
				shown++
			}
			if spans, err := redact.ProviderSpans(command, result.Spans); err == nil && len(spans) == 0 {
				t.Errorf("a provider sees %q", command)
			}
		}
		t.Logf("%d of %d shown", shown, matched)
		if matched < 1000 || shown > matched/500 {
			t.Fatalf("MUTATION-EFFECT random-keys-shown\n%d of %d", shown, matched)
		}
	}
}
