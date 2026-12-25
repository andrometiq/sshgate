package redact

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// This file is for commands and paths that a person approves by a redacted
// display. A rule matches by a name or a shape, not by what a shell does with
// the text, so a match can hold running code. Such a command is refused: neither
// the code nor the secret can be shown.

// ErrHiddenCode refuses a command. Its text goes to the agent and holds nothing
// of the request.
var ErrHiddenCode = errors.New("the display hides a part of this command as a secret, and a shell could run something in it that the approver does not see. " +
	"Put the secret in a file on the server and load it there: read -r APP_TOKEN </path/file; export APP_TOKEN; ... " +
	`A secret in the command itself must follow its name directly (NAME=value, "name":"value") and hold only letters, digits and _-./+=:%; quotes don't help. ` +
	`A value like "$(cat file)" or "$OTHER" after such a name is hidden too, so it is refused.`)

// ErrHiddenPath refuses a path.
var ErrHiddenPath = errors.New("the display hides directories of this path as a secret, so the approver does not see which file it is. Use a path without a name like token= or password= before a slash.")

// plainByte reports whether c is a plain character for every shell: unquoted,
// in either kind of quotes, and in a script that a nested shell reads. These are
// the characters that Python's shlex.quote leaves unquoted, without two. A comma
// between braces that stay visible splits one word into several. An "@" hides the
// host of a URL ("https://good.example:token=x@evil.example"), and curl sends the
// file x for "token=@x".
func plainByte(c byte) bool {
	return isRunByte(c) || strings.IndexByte("./+=:%", c) >= 0
}

const (
	assignment = `[A-Za-z_]\w*(?:\[[^\]\s]*\])?\+?=(?s:"(?:[^"\\]|\\.)*"|'[^']*'|\$'(?:[^'\\]|\\.)*'|\$\{[^}]*\}|\\.|[^\s"'\\])*`
	expansion  = `(?:\$(?:\w+|[@*#?!$-]|\{[^}]*\}))+` // can be empty, and then the next word runs
	keyword    = `!|\{|if|then|elif|else|while|until|do|time|coproc`
	redirect   = `\d*[<>]+[|&]?\s*[^\s;&|()<>]+`
	// What may stand between the start of a command and the word that runs.
	prefix = `(?:(?:` + assignment + `|` + expansion + `|` + keyword + `)(?:` + redirect + `)*|(?:` + redirect + `)+)\s+`
	// A word that begins with a directory or an expansion, and not with NAME= or scheme:
	program = "[^\\s;&|()<>`=:]*[/$][^\\s;&|()<>`]*"
)

// What stands before a hidden value, without the quote that opens it.
var (
	// The value is the word that the shell runs or a part of it. The second line is
	// for the script of an eval or "sh -c".
	beforeCommand = regexp.MustCompile("(?:^|[;&|()`\n])\\s*(?:" + prefix + `)*(?:` + program + `)?$` +
		`|["']\s*(?:` + prefix + `)+$`)
	// The value is, or is in, an expansion ("${KEY:-reboot}"), an arithmetic
	// expression, an alias, the target of a redirect or the end of a here-document.
	beforeActive = regexp.MustCompile(`(?:\$(?:\{[^}]*)?|\(\([^)]*|\balias\s[^;&|\n]*|[<>][<>&|-]*\s*)$`)
	// The rule took the value for that of a name, but a blank stands around the
	// separator. So the value starts a word of its own, and the shell runs the second
	// word of "APP_TOKEN= reboot", "x=token: reboot" and "flock /tmp/key: reboot".
	apart = regexp.MustCompile(`(?i)(?:(?:\S[:=]|authorization:bearer)["'\\]*\s+|\s[:=])$`)
	// Only "name: value" on a line of its own, as in YAML, is safe: there a shell
	// would take the name for the command.
	onOwnLine = regexp.MustCompile(`(?:^|\n)[ \t]*(?:- +)*(?:[\w.-]+|"[\w.-]+"|'[\w.-]+'):[ \t]+$`)
)

// maxPlainWork bounds the bytes that PlainSpans reads for one command: a second of
// time at most, and enough for 200 secrets in 10 KiB.
const maxPlainWork = 1 << 20

var errUnproven = errors.New("redact: the hidden spans could not be proven")

// PlainSpans returns the spans that RedactSpans found in the shell command s as
// a person may see them, or ErrHiddenCode. Each returned span is a plain value:
// it holds only plainByte characters and stands where a shell takes it for data.
// The quotes around a value are not in it, so the display shows them.
func PlainSpans(s string, spans []Span) ([]Span, error) {
	spans = slices.Clone(spans)
	work := 0
	for i := range spans {
		span := &spans[i]
		if quote := s[span.Start]; (quote == '"' || quote == '\'') && span.End-span.Start > 2 && s[span.End-1] == quote {
			span.Start++
			span.End--
		}
		for _, c := range []byte(s[span.Start:span.End]) {
			if !plainByte(c) {
				return nil, ErrHiddenCode
			}
		}
		readings := []string{strings.TrimRight(s[:span.Start], `"'\`)}
		// A "\" before a line break joins the lines, but not in a comment, in single
		// quotes or behind another "\". So the value must pass in both readings.
		if joined := strings.ReplaceAll(readings[0], "\\\n", ""); joined != readings[0] {
			readings = append(readings, joined)
		}
		for _, before := range readings {
			if work += len(before); work > maxPlainWork {
				return nil, ErrHiddenCode
			}
			if beforeCommand.MatchString(before) || beforeActive.MatchString(before) ||
				apart.MatchString(before) && !onOwnLine.MatchString(before) {
				return nil, ErrHiddenCode
			}
		}
	}
	return spans, nil
}

// RedactCommand is RedactSpans with the spans of PlainSpans. With ErrHiddenCode
// it still returns RedactString's output, for a record of the past; nobody may
// approve the command by it.
func RedactCommand(s string, salt [32]byte, rules []Rule) (SpanResult, error) {
	result, ok := RedactSpans(s, salt, rules)
	if !ok {
		return SpanResult{}, errUnproven
	}
	spans, err := PlainSpans(s, result.Spans)
	if err != nil || len(spans) == 0 {
		return result, err
	}
	var out strings.Builder
	at, hidden := 0, 0
	for _, span := range spans {
		out.WriteString(strings.ReplaceAll(s[at:span.Start], MarkerPrefix, NeutralizedMarkerPrefix))
		out.WriteString(FormatMarker(salt, []byte(s[span.Start:span.End])))
		at, hidden = span.End, hidden+span.End-span.Start
	}
	out.WriteString(strings.ReplaceAll(s[at:], MarkerPrefix, NeutralizedMarkerPrefix))
	return SpanResult{Redacted: out.String(), Spans: spans, HiddenBytes: hidden}, nil
}

// PathSpans returns spans, or ErrHiddenPath if one of them hides a slash in the
// path s. No shell reads the path of a transfer, but behind a hidden slash it can
// lead to any file.
func PathSpans(s string, spans []Span) ([]Span, error) {
	for _, span := range spans {
		if strings.Contains(s[span.Start:span.End], "/") {
			return nil, ErrHiddenPath
		}
	}
	return spans, nil
}

// RedactPath is RedactSpans for the path of a transfer.
func RedactPath(s string, salt [32]byte, rules []Rule) (SpanResult, error) {
	result, ok := RedactSpans(s, salt, rules)
	if !ok {
		return SpanResult{}, errUnproven
	}
	if _, err := PathSpans(s, result.Spans); err != nil {
		return SpanResult{}, err
	}
	return result, nil
}
