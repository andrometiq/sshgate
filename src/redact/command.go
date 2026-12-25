package redact

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// This file is for commands and paths that a person approves by a redacted
// display. A rule matches by a name or a shape, not by what a shell does with
// the text, so a match can hold running code, or say which file or host is meant.
// So each match in a command has one of three ends:
//   - It is plainly no secret, like a path or $NAME (shows): it is shown.
//   - It stands where it can only be a secret (hiddenPlace): it is hidden. To know
//     the place, splitShell reads the command as a shell does, and gives up on all
//     that shells read differently or that makes words out of other words.
//   - Otherwise the command is refused: neither the match nor the secret can be shown.

const hiddenCodeText = "the display hides %s of a command as a secret, and the approver can't see that it is only that. " +
	"Ask the user to put the secret in a file on the server, and load it: read -r APP_TOKEN </path/file; export APP_TOKEN; ... " +
	`In the command itself a secret goes only into NAME=value ./program, export NAME=value, --name=value, curl -H "Name: value", ` +
	`https://user:value@host or a line of cat <<EOF, with only letters, digits and _-./+=:%%, and no $, \ or comment in the command.`

// ErrHiddenCode refuses a command. Its text goes to the agent and holds nothing
// of the request.
var ErrHiddenCode = fmt.Errorf(hiddenCodeText, "a part")

// HiddenCodeError is an ErrHiddenCode that says which bytes of the command it is about.
type HiddenCodeError struct{ Start, End int }

func (e *HiddenCodeError) Error() string {
	return fmt.Sprintf(hiddenCodeText, fmt.Sprintf("bytes %d to %d", e.Start, e.End))
}

func (*HiddenCodeError) Unwrap() error { return ErrHiddenCode }

// ErrHiddenPath refuses a path.
var ErrHiddenPath = errors.New("the display hides directories of this path as a secret, so the approver does not see which file it is. Use a path without a name like token= or password= before a slash.")

// A name that says that its value is a secret. A bare "key" often names an object
// or a file, PASSWORD_COMMAND a program and OLDPWD a directory.
const secretName = `(?:[\w.-]*(?:pass|passwd|password|passphrase|token|secret|credentials?|cookie|api[_-]?hash)` +
	`|[\w.-]*(?:[_-]|api|access|account|auth|private|secret)key|[\w.-]+_pwd)(?:[_-]?(?:id|hash|old|new|\d+))?`

// The places for a hidden value, by the text before it in its word, or in its line of a here-document.
var (
	assigned     = regexp.MustCompile(`(?i)^([a-z_]\w*)=["']?$`)
	optionValue  = regexp.MustCompile(`(?i)^--(?:(?:env|from-literal)=)?(` + secretName + `)=["']?$`)
	settingValue = regexp.MustCompile(`(?i)^(` + secretName + `)=$`)
	headerValue  = regexp.MustCompile(`(?i)^["'](` + secretName + `|(?:proxy-)?authorization|cookie):[ \t]*(?:(?:bearer|basic|token)[ \t]+)?$`)
	formValue    = regexp.MustCompile(`(?i)^["']?(?:[\w.-]+=[^&"']*&)*(` + secretName + `)=$`)
	jsonValue    = regexp.MustCompile(`(?i)[{,]\s*"(` + secretName + `)"\s*:\s*"$`)
	queryValue   = regexp.MustCompile(`(?i)^["']?https?://[\w.:-]+/?[\w./%+=~-]*\?(?:[\w.-]+=[^&"']*&)*(` + secretName + `)=$`)
	userPassword = regexp.MustCompile(`(?i)^(?:(?:--)?[a-z_][\w-]*=)?["']?[a-z][a-z0-9+.-]*://[\w.%-]*:$`)
	// "name: value", "- name: value", "name = value", "a.name=value". Not "name= value":
	// in a script that runs the value.
	lineValue = regexp.MustCompile(`(?i)^[ \t]*(?:- +)*(?:export +|environment=|//[\w./-]+:)?["']?(` + secretName + `|key)(?:["']?:[ \t]+|[ \t]+=[ \t]+|=)["']?$`)

	secretVariable = regexp.MustCompile(`(?i)^` + secretName + `$`)
	// These end like a secret, but name a program, a file, a setting or a person to trust.
	noSecret = regexp.MustCompile(`(?i)askpass|lesskey|git_config|(?:cache|foreign|object|partition|primary|pub|public|row|s3|sort)[_-]?key`)

	// These run what they read, also from a file that the same command wrote.
	argumentRunner = regexp.MustCompile(`\b(?:xargs|parallel)\b`)
	hereDocument   = regexp.MustCompile(`^<<(-?)[ \t]*(?:'([\w.-]+)'|"([\w.-]+)"|([\w.-]+))(?:[\s;&|<>)]|$)`)
	name           = regexp.MustCompile(`\w+`)
)

// Programs that may read from a pipe in a command that hides something: they run nothing of it.
var readers = []string{"cat", "grep", "head", "jq", "less", "sort", "tail", "tee", "wc"}

// What a rule matches though it is no secret.
var (
	// Two directories deep, so that a password with a slash in front is none.
	shownPath      = regexp.MustCompile(`^(?:\.\.?|~)?/[\w.@:+%=~-]+/[\w./@:+%=~-]*$`)
	shownVariable  = regexp.MustCompile(`^(?:\$\w+|\$\{\w+\})$`)
	shownFile      = regexp.MustCompile(`^\$\(cat ([\w./-]+)\)$`)
	plainName      = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:--)?(?:key|session)\s*["']?\s*[=:]\s*["']?$`)
	pieces         = regexp.MustCompile(`[A-Z]+[a-z]*|[a-z]+|[0-9]+`)
	beforePassword = regexp.MustCompile(`://[\w.%-]*:$`)
	mixed          = regexp.MustCompile(`[A-Za-z][0-9]|[0-9][A-Za-z]`)
)

// shows says that value, before which stands before, is plainly no secret.
// Showing one can leak it, but it can't deceive the approver.
func shows(before, value string, rules []string) bool {
	if file := shownFile.FindStringSubmatch(value); file != nil {
		value = file[1]
	}
	if shownVariable.MatchString(value) {
		return true
	}
	if shownPath.MatchString(value) {
		return !slices.ContainsFunc(strings.Split(value, "/"), func(name string) bool {
			return strings.ContainsAny(name, "0123456789") && strings.ToLower(name) != name && strings.ToUpper(name) != name
		})
	}
	if len(rules) == 1 && rules[0] == genericEntropyRuleID {
		// Words, as in the name of a policy or a backup: their runs of letters and
		// of digits are long. Of random keys, 1 in 1000 looks like that.
		found := pieces.FindAllString(value, -1)
		return len(found) > 0 && 10*len(strings.Join(found, "")) >= 45*len(found)
	}
	// "key:generate", "Key=Name", "--key=backups/2026/db.sql"
	return plainName.MatchString(before) && len(value) < genericMinLen && !mixed.MatchString(value)
}

var errUnproven = errors.New("redact: the hidden spans could not be proven")

// PlainSpans returns the spans that RedactSpans found in the shell command s as
// a person may see them, or a HiddenCodeError. The quotes around a value are not
// in its span, so the display shows them.
func PlainSpans(s string, spans []Span) ([]Span, error) {
	var hidden []Span
	for _, span := range spans {
		if quote := s[span.Start]; (quote == '"' || quote == '\'') && span.End-span.Start > 2 && s[span.End-1] == quote {
			span.Start++
			span.End--
		}
		before := s[max(0, span.Start-128):span.Start]
		// The filter takes "user:password@host" too far, or a password with an "@" not
		// far enough. The last "@" in front of the path ends it.
		if beforePassword.MatchString(before) {
			authority := s[span.Start:]
			if end := strings.IndexAny(authority, "/?#\"' \t\n"); end >= 0 {
				authority = authority[:end]
			}
			if host := strings.LastIndexByte(authority, '@'); host > 0 {
				span.End = span.Start + host
			}
		}
		if !shows(before, s[span.Start:span.End], span.RuleIDs) {
			hidden = append(hidden, span)
		}
	}
	if len(hidden) == 0 {
		return nil, nil
	}
	parts, ok := splitShell(s)
	ok = ok && !argumentRunner.MatchString(unquoted(s))
	used := usedNames(s)
	for _, span := range hidden {
		at := slices.IndexFunc(parts, func(p shellPart) bool { return p.start <= span.Start && span.End <= p.end })
		if !ok || at < 0 || !secretValue(s[span.Start:span.End]) || !hiddenPlace(s, parts[at], span, used) {
			return nil, &HiddenCodeError{span.Start, span.End}
		}
	}
	return hidden, nil
}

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

// hiddenPlace says whether the value at span, in part, can only be a secret.
func hiddenPlace(s string, part shellPart, span Span, used map[string]bool) bool {
	start := part.start
	if part.hereDoc {
		start += strings.LastIndexByte(s[start:span.Start], '\n') + 1
	}
	before, after := s[start:span.Start], s[span.End:part.end]
	secret := func(place *regexp.Regexp) bool {
		found := place.FindStringSubmatch(before)
		return found != nil && !noSecret.MatchString(found[1])
	}
	command, variables := program(part.before)
	switch {
	case strings.ContainsFunc(before, func(r rune) bool { return r > 0x7e }): // (?i) has a "k" outside of ASCII
		return false
	case part.hereDoc:
		return len(command) > 0 && (command[0] == "cat" || command[0] == "tee") &&
			(secret(lineValue) || secret(jsonValue) || userPassword.MatchString(strings.TrimLeft(before, " \t")) && strings.HasPrefix(after, "@"))
	case part.target:
		return false
	case userPassword.MatchString(before) && strings.HasPrefix(after, "@") && !strings.Contains(s[span.Start:span.End], "/"):
		return len(command) > 0 || assignment.MatchString(before)
	case variables && assigned.MatchString(before):
		set := assigned.FindStringSubmatch(before)[1]
		return secretVariable.MatchString(set) && !noSecret.MatchString(set) && !used[set] && len(after) < 2
	case len(command) == 0 || slices.ContainsFunc(command, endsOptions) || slices.Contains(reserved, command[0]): // then it is a program or a file
		return false
	case secret(optionValue):
		return len(after) < 2
	case secret(queryValue):
		return true
	case command[0] == "docker" && command[len(command)-1] == "--env",
		(command[0] == "helm" || command[0] == "kubectl") && slices.Contains([]string{"--set", "--set-string", "--from-literal"}, command[len(command)-1]):
		return secret(settingValue)
	case command[0] != "curl":
		return false
	}
	// "-H value" or "-Hvalue", "--header value" or "--header=value"
	last := len(command) - 1
	option := command[last]
	if at := strings.IndexAny(before, `"'`); at > 0 {
		option, before, last = strings.TrimSuffix(before[:at], "="), before[at:], last+1
	}
	if last > 0 && strings.HasPrefix(unquoted(command[last-1]), "-") && !curlFlags.MatchString(command[last-1]) { // "-o -H" makes a file named -H, and the value a URL
		return false
	}
	switch option {
	case "-H", "--header":
		return secret(headerValue) && len(after) < 2
	case "-d", "--data", "--data-raw", "--data-binary", "--json":
		return strings.HasPrefix(before, "'") && secret(jsonValue) || secret(formValue)
	case "-F", "--form", "--data-urlencode":
		return secret(formValue)
	}
	return false
}

var (
	assignment = regexp.MustCompile(`^[A-Za-z_]\w*=`)
	descriptor = regexp.MustCompile(`^\d+$`)
	// The options of curl that take no value.
	curlFlags = regexp.MustCompile(`^(?:-[sSfLkviG]+|--(?:silent|show-error|fail|fail-with-body|location|insecure|verbose|include|get|compressed))$`)
	// Words of the shell that a program follows.
	reserved = []string{"if", "then", "elif", "else", "while", "until", "do", "!", "{", "}", "time", "coproc"}
)

// program returns the words from the program on. variables says that a further
// NAME=value sets a variable: no program came yet, or only export or env.
func program(words []string) (command []string, variables bool) {
	if len(words) > 0 && words[0] == "sudo" {
		words = words[1:]
		if len(words) > 0 && words[0] == "-u" {
			words = words[min(2, len(words)):]
		}
	}
	command = words
	skip := func(words []string) []string {
		for len(words) > 0 && assignment.MatchString(words[0]) {
			words = words[1:]
		}
		return words
	}
	command = skip(command)
	if len(command) > 0 && (command[0] == "env" || command[0] == "export") {
		if rest := skip(command[1:]); len(rest) == 0 || command[0] == "env" {
			return rest, len(rest) == 0
		}
	}
	return command, len(command) == 0
}

func unquoted(word string) string { return strings.NewReplacer(`"`, "", "'", "").Replace(word) }

func endsOptions(word string) bool {
	word = unquoted(word)
	return word == "--" || word == "-"
}

// shellPart is a word of a command as it is written, with its quotes, or the
// text of a here-document.
type shellPart struct {
	start, end int
	before     []string // the words before it in its simple command; for a here-document all of them
	target     bool     // the file of a redirection
	hereDoc    bool
}

// splitShell splits s as every shell does, or returns false. It knows no
// expansion, no backslash but between two words at the end of a line, and no comment.
func splitShell(s string) (parts []shellPart, ok bool) {
	type document struct {
		end     string
		tabs    bool
		literal bool // the delimiter is quoted, so the shell expands nothing
		command *[]string
	}
	var pending []document
	words, target, piped := new([]string), false, false
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '\\':
			if i == 0 || !strings.HasPrefix(s[i:], "\\\n") || s[i-1] != ' ' && s[i-1] != '\t' {
				return nil, false
			}
			i += 2
		case c == '\n' && len(pending) > 0:
			i++
			for _, doc := range pending {
				start, closed := i, false
				for i < len(s) && !closed {
					line, _, _ := strings.Cut(s[i:], "\n")
					text := line
					if doc.tabs {
						text = strings.TrimLeft(line, "\t")
					}
					if closed = text == doc.end; closed {
						if !doc.literal && strings.ContainsAny(s[start:i], "\\$`") {
							return nil, false
						}
						parts = append(parts, shellPart{start: start, end: i, before: *doc.command, hereDoc: true})
					}
					i = min(i+len(line)+1, len(s))
				}
				if !closed {
					return nil, false
				}
			}
			piped = piped && len(*words) == 0 // "cat <<E |": the next line is behind the pipe
			pending, words, target = nil, new([]string), false
		case c == '<' && strings.HasPrefix(s[i:], "<<"):
			found := hereDocument.FindStringSubmatch(s[i:])
			if found == nil {
				return nil, false
			}
			pending = append(pending, document{found[2] + found[3] + found[4], found[1] != "", found[4] == "", words})
			i += len(strings.TrimRight(found[0], " \t\n;&|<>)"))
		case c == '<' || c == '>':
			target = true
			i++
			if i < len(s) && strings.IndexByte(">|&", s[i]) >= 0 {
				i++
			}
		case c == '(':
			// Only a subshell. zsh has patterns with "(" in a word, and "((" calculates.
			if i++; len(*words) > 0 || target || i < len(s) && s[i] == '(' {
				return nil, false
			}
		case strings.IndexByte("\n;&|)", c) >= 0:
			// The program behind a pipe can stand on the next line.
			piped = c == '|' && !strings.HasPrefix(s[i:], "||") || piped && c == '\n' && len(*words) == 0
			i++
			if c == '&' && i < len(s) && s[i] == '>' { // bash redirects, sh starts a new command
				return nil, false
			}
			if strings.IndexByte(";&|", c) >= 0 && i < len(s) && (s[i] == c || c == '|' && s[i] == '&') {
				i++
			}
			words, target = new([]string), false
			if c == ')' {
				*words = append(*words, ")") // no program can follow
			}
		default:
			start := i
			for quote := byte(0); i < len(s) && (quote != 0 || strings.IndexByte(" \t\n;&|()<>", s[i]) < 0); i++ {
				switch at := s[i]; {
				case at == '\\' || at == '$' || at == '`' || at == 0x7f || at < ' ' && at != '\t' && at != '\n',
					at == '\n' && len(pending) > 0, quote == 0 && at == '#' && i == start:
					return nil, false
				case quote == 0 && (at == '"' || at == '\''):
					quote = at
				case at == quote:
					quote = 0
				}
				if i == len(s)-1 && quote != 0 {
					return nil, false
				}
			}
			text := s[start:i]
			if i < len(s) && (s[i] == '<' || s[i] == '>') {
				if descriptor.MatchString(text) { // as in "2>file"
					continue
				} else if text[0] == '{' { // bash takes "{x}>file" as one, sh does not
					return nil, false
				}
			}
			if text == "case" || text == "[[" { // "|" and ")" mean something else in them
				return nil, false
			}
			parts = append(parts, shellPart{start: start, end: i, before: *words, target: target}) // words only grows
			if target {
				target = false
				continue
			}
			*words = append(*words, text)
			if piped && !assignment.MatchString(text) {
				command, _ := program(*words)
				if len(command) > 0 && !slices.Contains(readers, command[0]) {
					return nil, false
				}
				piped = len(command) == 0
			}
		}
	}
	return parts, len(pending) == 0
}

// usedNames returns every word of s that is not just set or exported there.
func usedNames(s string) map[string]bool {
	used := map[string]bool{}
	previous := ""
	for _, at := range name.FindAllStringIndex(s, -1) {
		word := s[at[0]:at[1]]
		if !strings.HasPrefix(s[at[1]:], "=") && previous != "export" {
			used[word] = true
		}
		previous = word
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
	if err != nil {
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
