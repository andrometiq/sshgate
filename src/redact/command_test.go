package redact_test

import (
	"context"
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
	}
}

// checkSpans is the property of an accepted command. The set is written out here,
// so that a change of plainByte needs a change of this test.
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

// TestHiddenValueNeverRuns asks a real shell. Random commands are put together
// from the parts below; the values "reboot" and token are programs of the test.
// They run in many of the refused commands, and may not run in an accepted one.
func TestHiddenValueNeverRuns(t *testing.T) {
	const token = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
	bin, work := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, program := range []string{filepath.Join(bin, "reboot"), filepath.Join(bin, token), filepath.Join(work, "d", "token=reboot")} {
		if err := os.WriteFile(program, []byte("#!/bin/sh\n: > \"$RAN\"\n"), 0o500); err != nil {
			t.Fatal(err)
		}
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	marks, run := t.TempDir(), 0
	runs := func(cmd string) bool {
		t.Helper()
		run++ // a mark of its own: a program can outlive the shell that started it
		ran := filepath.Join(marks, strconv.Itoa(run))
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, sh, "-c", cmd)
		c.Dir, c.Env = work, []string{"PATH=" + bin, "RAN=" + ran}
		_ = c.Run()
		if ctx.Err() != nil {
			t.Fatalf("%q hangs", cmd)
		}
		return os.Remove(ran) == nil
	}
	for _, cmd := range []string{"password=\nreboot", "true; " + token, "./d/token=reboot"} {
		if !runs(cmd) {
			t.Fatalf("%q does not run its program: the test proves nothing", cmd)
		}
	}
	parts := []string{
		"password", "APP_TOKEN", "x=token", "x", "echo", "true", "./d/token", "eval 'password", `eval "true password`, "$APP_TOKEN", "${APP_TOKEN}", "exec ", "command ", "export APP_TOKEN", "APP_TOKEN=reboot", "set -- APP_TOKEN=reboot", "${1#*=}", "./d/",
		"=", ":", "=", ":", " ", " ", " ", "\n", "\\\n", "'", `"`, "\\", "$", "${X:-", "}", "$(", ")", "`", ";", "|", "&&", ">f ", "<f ", "! ", "{ ", "if ", "# ", "$X", "''",
		"reboot", "reboot", "reboot", token, token, "a;reboot", "a|reboot", "$(reboot)", "abcd",
	}
	random := rand.New(rand.NewPCG(1, 2))
	accepted, active := 0, 0
	for accepted < 1500 {
		var b strings.Builder
		for range 2 + random.IntN(9) {
			b.WriteString(parts[random.IntN(len(parts))])
		}
		cmd := b.String()
		shown, err := redact.RedactCommand(cmd, [32]byte{1}, combined())
		if err != nil {
			if active < 20 && runs(cmd) {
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
		if runs(cmd) && !runs(visible) {
			t.Errorf("the hidden part of %q runs, shown %q", cmd, masked(cmd, shown.Spans))
		}
	}
	if active < 20 {
		t.Fatalf("only %d refused commands ran the hidden program", active)
	}
}
