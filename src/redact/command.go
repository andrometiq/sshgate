package redact

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// This file is for commands and paths that a person approves by a redacted
// display. A rule matches by a name or a shape, not by what a shell does with
// the text, so a match can hold running code, or say which file or host is meant.
// So a value may be hidden only in the few places that are listed here, where it
// is a secret and nothing else. Any other command with a match is refused:
// neither the match nor the secret can be shown.

// ErrHiddenCode refuses a command. Its text goes to the agent and holds nothing
// of the request.
var ErrHiddenCode = errors.New("the display hides a part of this command as a secret, and the approver can't see that it is only that. " +
	"Put the secret in a file on the server and load it there: read -r APP_TOKEN </path/file; export APP_TOKEN; ... " +
	`In the command itself a secret goes only into NAME=value, --name=value, -H "Name: value", {"name":"value"} or https://user:value@host, ` +
	`with only letters, digits and _-./+=:%, and without $NAME, $(...), eval or a pipe into a shell in the same command.`)

// ErrHiddenPath refuses a path.
var ErrHiddenPath = errors.New("the display hides directories of this path as a secret, so the approver does not see which file it is. Use a path without a name like token= or password= before a slash.")

// secretValue is what may be hidden. Each character is plain for every shell:
// unquoted, in either kind of quotes, and in a script that a nested shell reads.
// These are the characters that Python's shlex.quote leaves unquoted, without two:
// a comma splits a word between braces, and an "@" hides the host of a URL and
// makes curl send a file. The value can't look like a path or a host with one.
func secretValue(v string) bool {
	for _, c := range []byte(v) {
		if !isRunByte(c) && strings.IndexByte("./+=:%", c) < 0 {
			return false
		}
	}
	return v != "" && v[0] != '/' && v[0] != '.' && !strings.Contains(v, "..") && !strings.Contains(v, ":/")
}

const (
	// A name that says that its value is a secret. PASSWORD_COMMAND and ASKPASS name a program.
	secretName = `[\w-]*(?:pass|passwd|password|passphrase|pwd|token|secret|key|auth|pat|credentials?)(?:[_-]?(?:id|hash|old|new|\d+))?`
	wordStart  = `(?:^|[\s;&|(])["']?`
)

// The places for a hidden value, by the text before it.
var (
	// A variable: NAME=value, also as an argument (env, export, docker -e) and in --from-literal=NAME=value.
	inVariable = regexp.MustCompile(`(?i)` + wordStart + `(?:--?[a-z][\w-]*=)?([a-z_]\w*)=["']?$`)
	inPlace    = regexp.MustCompile(`(?i)(?:` + strings.Join([]string{
		// --password=value, --token value
		wordStart + `--?` + secretName + `(?:=|[ \t]+)["']?`,
		// A header of an HTTP request. Without the option, "flock 'key: reboot'" over ssh runs reboot.
		`(?:\s-H|\s--header)[ =]?["']` + `[\w-]+:[ \t]*(?:(?:bearer|basic|token)[ \t]+)?`,
		// JSON. A blank after the colon makes two words in a nested shell, so only in the body of a request.
		`[{,]\\?"[\w.-]+\\?":\\?"`,
		"(?:\\s-d|\\s--data(?:-[a-z]+)?|\\s--json)[ =]?'[{\\[][^';|&()$`]*\"[\\w.-]+\"\\s*:\\s*\"",
		// The query and the path of a URL. Its host stays visible.
		`\bhttps?://[^\s"'?#/@]+/[^\s"'#]*`,
		`"[^\s"'?]*\?(?:[^\s"'?]*&)?[\w.-]+=`,
		// A line of its own in a file: "name: value", "- name: value", "name = value", "a.name=value".
		// A shell would take the name for the command.
		`(?:^|\n)[ \t]*(?:- +)*["']?[\w.-]+["']?:[ \t]+["']?`,
		`(?:^|\n)[ \t]*[\w.-]*` + secretName + `[ \t]*=[ \t]*["']?`,
	}, "|") + `)$`)
	// The password of a URL. An "@" follows.
	inUserinfo = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s/@"'?#:]*:$`)

	secretVariable = regexp.MustCompile(`(?i)^` + secretName + `$`)
	askpass        = regexp.MustCompile(`(?i)askpass$`)

	// A command that makes words out of other words can run a value wherever it stands.
	computes = regexp.MustCompile("`|[$<>]\\(|\\$\\{\\w*[^\\w}]|\\b(?:eval|xargs|alias|source)\\b" +
		`|\|[^;|]*\b(?:(?:ba|da|z|k)?sh|python[\d.]*|perl|ruby|node|php)\b`)
	word = regexp.MustCompile(`\w+`)
)

// maxBefore bounds the text that is read before one value.
const maxBefore = 1 << 10

var errUnproven = errors.New("redact: the hidden spans could not be proven")

// PlainSpans returns the spans that RedactSpans found in the shell command s as
// a person may see them, or ErrHiddenCode. The quotes around a value are not in
// its span, so the display shows them.
func PlainSpans(s string, spans []Span) ([]Span, error) {
	if len(spans) == 0 {
		return nil, nil
	}
	if computes.MatchString(s) {
		return nil, ErrHiddenCode
	}
	spans = slices.Clone(spans)
	used := usedNames(s)
	for i := range spans {
		span := &spans[i]
		if quote := s[span.Start]; (quote == '"' || quote == '\'') && span.End-span.Start > 2 && s[span.End-1] == quote {
			span.Start++
			span.End--
		}
		if value := s[span.Start:span.End]; !secretValue(value) {
			return nil, ErrHiddenCode
		} else if before := lastLines(s[:span.Start]); !hasPlace(before, value, s[span.End:], used) ||
			// A "\" before a line break joins the lines, but not in a comment, in single
			// quotes or behind another "\". So the place must be right in both readings.
			!hasPlace(strings.ReplaceAll(before, "\\\n", ""), value, s[span.End:], used) {
			return nil, ErrHiddenCode
		}
	}
	return spans, nil
}

// lastLines returns the end of before. If something is cut off, no place starts there.
func lastLines(before string) string {
	if len(before) <= maxBefore {
		return before
	}
	return "/" + before[len(before)-maxBefore:]
}

func hasPlace(before, value, after string, used map[string]bool) bool {
	if name := inVariable.FindStringSubmatch(before); name != nil {
		return secretVariable.MatchString(name[1]) && !askpass.MatchString(name[1]) && !used[name[1]]
	}
	return inPlace.MatchString(before) ||
		inUserinfo.MatchString(before) && strings.HasPrefix(after, "@") && !strings.Contains(value, "/")
}

// usedNames returns every word of s that is not just set or exported there.
func usedNames(s string) map[string]bool {
	used := map[string]bool{}
	previous := ""
	for _, at := range word.FindAllStringIndex(s, -1) {
		name := s[at[0]:at[1]]
		if !strings.HasPrefix(s[at[1]:], "=") && previous != "export" || at[0] > 0 && s[at[0]-1] == '$' {
			used[name] = true
		}
		previous = name
	}
	return used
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
