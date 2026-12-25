package redact

import (
	"cmp"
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
//     the place, readCommand must know the whole command: one program, or one file
//     that is written, in the few forms that every shell reads the same way.
//   - Otherwise the command is refused: neither the match nor the secret can be shown.

// The rule for a value behind a name like token or key.
const assignmentRuleID = "sshgate-sensitive-assignment"

const hiddenCodeText = "the display hides %s as a secret, and nothing proves that it is one. " +
	"Let the user put the secret in a file there, and load it: read -r TOKEN </path/file; export TOKEN; ... " +
	"If it is none, try a blank for the = (--secret name). " +
	`One program may hold one: API_TOKEN=value ./program, --password=value (no /), curl -H "X-Api-Token: value", ` +
	"https://user:value@host, or cat >.env <<EOF of NAME=value. No $ or \\. The value: 10 or more letters and digits (both), no . : or %%"

// ErrHiddenCode refuses a command. Its text goes to the agent and holds nothing
// of the request.
var ErrHiddenCode = fmt.Errorf(hiddenCodeText, "a part of a command")

// HiddenCodeError is an ErrHiddenCode that says which bytes it is about. Field,
// if the caller sets it, is the signer's own name for the command.
type HiddenCodeError struct {
	Start, End int
	Field      string
}

func (e *HiddenCodeError) Error() string {
	return fmt.Sprintf(hiddenCodeText, fmt.Sprintf("bytes %d to %d of %s", e.Start, e.End, cmp.Or(e.Field, "a command")))
}

func (*HiddenCodeError) Unwrap() error { return ErrHiddenCode }

// ErrHiddenPath refuses a path.
var ErrHiddenPath = errors.New("the display hides directories of this path as a secret, so the approver does not see which file it is. Use a path without a name like token= or password= before a slash.")

// A name whose value can only be a secret. Many others that end alike name a host
// (PROXY_PASS), a file (SERVICE_ACCOUNT_KEY), an object (accessKey, TLS_SECRET) or whom
// to trust (COSIGN_KEY).
const secretName = `(?:(?:[\w.-]*[_.-])?pass|[\w.-]*(?:passwd|password|passphrase|token|api[_-]?hash|secret[_-]?id` +
	`|(?:api|app|secret|secret[_-]?access)[_-]?key` +
	`|(?:access|api|app|auth|client|consumer|cookie|hmac|jwt|session|shared|signing|token|webhook)[_-]?secret)|[\w.-]*(?:db|sql)_pwd)`

// The places for a hidden value, by the text before it in its word, or in its line of a here-document.
var (
	assigned = regexp.MustCompile(`(?i)^([a-z_]\w*)=["']?$`)
	// Not --token or --api-key: for some programs that is the name of an object or a device.
	optionValue    = regexp.MustCompile(`(?i)^--(?:[\w-]+[_-])?(?:pass|passwd|password|passphrase)=["']?$`)
	variableOption = regexp.MustCompile(`(?i)^--(?:env|from-literal)=(` + secretName + `|aws_access_key_id)=["']?$`)
	settingValue   = regexp.MustCompile(`(?i)^(` + secretName + `)=$`)
	headerValue    = regexp.MustCompile(`(?i)^["'](` + secretName + `|(?:proxy-)?authorization|cookie):[ \t]*(?:(?:bearer|basic|token)[ \t]+)?$`)
	formValue      = regexp.MustCompile(`(?i)^["']?(?:[\w.-]+=[^&"']*&)*(` + secretName + `)=$`)
	jsonValue      = regexp.MustCompile(`(?i)[{,]\s*"(` + secretName + `)"\s*:\s*"$`)
	queryValue     = regexp.MustCompile(`(?i)^["']?https?://[\w.:-]+/?[\w./%+=~-]*\?(?:[\w.-]+=[^&"']*&)*(` + secretName + `)=$`)
	userPassword   = regexp.MustCompile(`(?i)^(?:(?:--)?[a-z_][\w-]*=)?["']?[a-z][a-z0-9+.-]*://[\w.%-]*:$`)
	// Files with only these lines can hide a value. In others a line can go on with a
	// command from above, name a host for a line below, or mean what only that program knows.
	envLine = regexp.MustCompile(`^(?:#.*|[A-Za-z_]\w*=(?:[\w./:=@%+,~?-]*|'[\w ./:=@%+,~?&-]*'|"[\w ./:=@%+,~?&-]*"))?$`)

	secretVariable = regexp.MustCompile(`(?i)^(?:` + secretName + `|aws_access_key_id)$`)
	noSecret       = regexp.MustCompile(`(?i)(?:(?:ajp|fastcgi|grpc|memcached|proxy|scgi|uwsgi)[_-]?pass|cluster_token|nss_wrapper_passwd|user_sub_token|-secret)$`)
	// An option like --vault-password is short for one that names a program or a file.
	noSecretOption = regexp.MustCompile(`(?i)(?:^|[_-])(?:ajp|become|conn|connection|fastcgi|grpc|memcached|proxy|scgi|uwsgi|vault)[_-]pass`)
	// Behind these the next word is code.
	codeOption = regexp.MustCompile(`^(?:-(?:[^-].*)?[cEer]|--?(?:command|eval|exec))$`)
	// A word that is no code for any program. These programs run no word at all, but for "system <command>" of mysql.
	plainWord   = regexp.MustCompile(`^(?:\w+=[a-z][\w+.-]*://[\w./:=@%+,~?-]*|[\w./:=@%+,~-]*)$`) // a "?" only in NAME=URL
	runsNothing = []string{"curl", "mariadb", "mariadb-dump", "mysql", "mysqladmin", "mysqldump", "pg_dump", "pg_restore", "psql"}
	mayRun      = regexp.MustCompile(`(?i)\||\bsystem\s`)
	// These run what they read, which can be the value itself, or need only plain words for code.
	runsInput = regexp.MustCompile(`(?:(?:perl|raku|ruby|xargs)|(?:^(?:-\w*S)?|[/=:,])(?:parallel|[gs]?sed))(?:\d[\w.-]*)?$|(?:cmdline|environ)(?:$|\W)|^--expand-|(?:PERL5\w*|RUBYOPT|RUBYLIB|NODE_OPTIONS)=|(?i:data:)`)
	name      = regexp.MustCompile(`\w+`)
)

// Programs that may read from a pipe in a command that hides something: they run nothing of it.
var readers = []string{"cat", "grep", "gzip", "head", "jq", "tail", "tee", "wc", "zstd"}

// What a rule matches though it is no secret.
var (
	// Two directories deep, so that a password with a slash in front is none.
	shownPath     = regexp.MustCompile(`^(?:\.\.?|~)?/[\w.@:+%=~-]+/[\w./@:+%=~-]*$`)
	shownVariable = regexp.MustCompile(`^(?:\$[A-Z_][A-Z0-9_]*|\$[a-z_]+\d*|\$\d|\$\{\w+(?::?\?[^$\x60{}]*|:?-)?\})$`)
	camelVariable = regexp.MustCompile(`^\$[A-Za-z]+$`)
	// Also how a program reads a value: process.env.X, os.environ["X"], ENV["X"], var.x,
	// "{{ x }}", printf 'X=%s\n', sed 's/^X=.*/X=$X/'. The match may end in the middle.
	shownWord = regexp.MustCompile(`^(?:NULL|null|None|true|false|process\.env(?:\.\w+|\[)|os\.environ(?:\[|\.get\(?)|(?:os\.)?getenv\(?|ENV(?:\[|\.fetch\(?)` +
		`|\w*(?:PLACEHOLDER|CHANGEME)\w*|var\.\w+|\{\{[ \w.-]*\}\}|%s(?:\\n)?|\.\*/\w+=|\w+,Value=[\w./:-]*)[,;)\]}]*$`)
	shownFile      = regexp.MustCompile(`^\$\(cat ([\w./-]+)\)$`)
	messageFor     = regexp.MustCompile(`\$\{\w+:$`) // "${DB_PASSWORD:?not set}"
	plainName      = regexp.MustCompile(`(?i)(?:^|[^\w-])(?:--)?(?:key|session)\s*["']?\s*[=:]\s*["']?$`)
	pieces         = regexp.MustCompile(`[A-Z]+[a-z]*|[a-z]+|[0-9]+`)
	beforePassword = regexp.MustCompile(`://[\w.%-]*:$`)
	mixed          = regexp.MustCompile(`[A-Za-z][0-9]|[0-9][A-Za-z]`)
	oneWord        = regexp.MustCompile(`^[A-Z/]?[a-z]{1,15}$`) // also "/etc"
)

// shows says that the value at span is plainly no secret. Showing one can leak it,
// but it can't deceive the approver. toProvider is false for one that only looks like
// words: a few random keys do too, and those are not for an AI provider.
func shows(s string, span Span) (toPerson, toProvider bool) {
	both := func(shown bool) (bool, bool) { return shown, shown }
	before, value := s[max(0, span.Start-128):span.Start], s[span.Start:span.End]
	if file := shownFile.FindStringSubmatch(value); file != nil {
		value = file[1]
	}
	if value[0] == '$' {
		// In single quotes "$ecret" is a password. "$NAME" is not likely one.
		quoted := strings.HasSuffix(before, "'") && strings.ToUpper(value) != value && value[1] != '{'
		return both(!quoted && (shownVariable.MatchString(value) || camelVariable.MatchString(value) && !strings.Contains(s[:span.Start], "'")))
	}
	if shownWord.MatchString(value) || value[0] == '?' && messageFor.MatchString(before) {
		return both(true)
	}
	if shownPath.MatchString(value) {
		return both(!slices.ContainsFunc(strings.Split(value, "/"), func(name string) bool {
			return strings.ContainsAny(name, "0123456789") && strings.ToLower(name) != name && strings.ToUpper(name) != name
		}))
	}
	// "key:generate", "Key=Name", "--key=backups/2026/db.sql", but not with a known shape
	bare := plainName.MatchString(before) && !slices.ContainsFunc(span.RuleIDs, func(id string) bool {
		return id != assignmentRuleID && id != genericEntropyRuleID
	})
	if len(span.RuleIDs) == 1 && span.RuleIDs[0] == genericEntropyRuleID || bare && len(value) >= genericMinLen {
		// Words, as in the name of a policy or a backup: their runs of letters and
		// of digits are long. Of random keys, 1 in 1000 looks like that.
		found := pieces.FindAllString(value, -1)
		return len(found) > 0 && 10*len(strings.Join(found, "")) >= 45*len(found), false
	}
	return bare && !mixed.MatchString(value), bare && oneWord.MatchString(value)
}

var errUnproven = errors.New("redact: the hidden spans could not be proven")

// PlainSpans returns the spans that RedactSpans found in the shell command s as
// a person may see them, or a HiddenCodeError. The quotes around a value are not
// in its span, so the display shows them.
func PlainSpans(s string, spans []Span) ([]Span, error) {
	hidden, _, err := plainSpans(s, spans)
	return hidden, err
}

// ProviderSpans is PlainSpans for an AI provider: a value that only looks harmless
// stays hidden too. If such a value could be code, that is refused: the provider would
// judge the command without it.
func ProviderSpans(s string, spans []Span) ([]Span, error) {
	hidden, private, err := plainSpans(s, spans)
	for _, span := range private {
		if !slices.ContainsFunc(hidden, func(h Span) bool { return h.Start == span.Start }) && !secretValue(s[span.Start:span.End]) {
			return nil, &HiddenCodeError{Start: span.Start, End: span.End}
		}
	}
	return private, err
}

func plainSpans(s string, spans []Span) (hidden, private []Span, err error) {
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
		toPerson, toProvider := shows(s, span)
		if !toPerson {
			hidden = append(hidden, span)
		}
		if !toProvider {
			private = append(private, span)
		}
	}
	if len(hidden) == 0 {
		return nil, private, nil
	}
	parts, ok := readCommand(s)
	if ok && runsWord(s, parts) {
		ok = false
	}
	used := usedNames(s + "\n" + unquoted(s)) // a shell reads API''_KEY as API_KEY
	for _, span := range hidden {
		at := slices.IndexFunc(parts, func(p shellPart) bool { return p.start <= span.Start && span.End <= p.end })
		if !ok || at < 0 || !secretValue(s[span.Start:span.End]) || !looksRandom(s[span.Start:span.End]) || !hiddenPlace(s, parts[at], span, used) {
			return nil, nil, &HiddenCodeError{Start: span.Start, End: span.End}
		}
	}
	return hidden, private, nil
}

// secretValue is what may be hidden. Each character is plain for every shell:
// unquoted, in either kind of quotes, and in a script that a nested shell reads.
// These are the characters that Python's shlex.quote leaves unquoted, without three:
// a comma splits a word between braces, an "@" hides the host of a URL and makes
// curl send a file, and "%2e" is a dot in a host. It is no path from the root.
func secretValue(v string) bool {
	for _, c := range []byte(v) {
		if !isRunByte(c) && strings.IndexByte("./+=:", c) < 0 {
			return false
		}
	}
	return v != "" && v[0] != '/'
}

// Tokens with a "." or ":": of JWT, SendGrid, Vault, GitLab and Telegram, and a key of
// Laravel. No host ends like one: a last part has at most 63 characters and no digit first.
var knownToken = regexp.MustCompile(`^(?:eyJ[\w-]+\.eyJ[\w-]+\.[\w-]{43,}|SG\.[\w-]{22}\.[\w-]{43}|hvs\.[\w-]{64,}` +
	`|glpat-[\w-]{27,}\.\d[0-9a-z]{8}|\d{6,10}:A[\w-]{33,35}|base64:[A-Za-z0-9+/]{43}=)$`)

// A path without its first "/", as "cd / &&" may stand in front.
var fromRoot = regexp.MustCompile(`^(?:X11|bin|boot|dev|etc|home|lib\d*|mnt|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)/`)

// looksRandom says that v is hardly the name of a program, file or host. There is
// always one more program that can run or reach a value it finds, and then this is
// what the approver must not miss. A weak password is refused too.
func looksRandom(v string) bool {
	if knownToken.MatchString(v) {
		return true
	}
	lower, upper := strings.ToLower(v), strings.ToUpper(v)
	return len(v) >= 10 && strings.ContainsAny(v, "0123456789") && lower != upper && !strings.ContainsAny(v, ".:") &&
		!strings.HasPrefix(lower, "0x") && // can be the address of a host
		(!strings.Contains(v, "/") || v != lower && v != upper) && !fromRoot.MatchString(v)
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
	variable := func() bool {
		set := assigned.FindStringSubmatch(before)
		return set != nil && secretVariable.MatchString(set[1]) && !noSecret.MatchString(set[1])
	}
	unused := func(variable string) bool { return name.FindString(variable) == variable && !used[variable] } // used has no "my.key"
	command, variables := program(part.before)
	password := strings.HasPrefix(after, "@") && !strings.Contains(s[span.Start:span.End], "/") // in a URL
	switch {
	case strings.ContainsFunc(before, func(r rune) bool { return r > 0x7e }): // (?i) has a "k" outside of ASCII
		return false
	case part.hereDoc:
		after, _, _ = strings.Cut(after, "\n")
		inURL := assignment.MatchString(before) && userPassword.MatchString(before) && password
		return (inURL || variable() && len(after) < 2) &&
			!slices.ContainsFunc(strings.Split(s[part.start:part.end], "\n"), func(line string) bool { return !envLine.MatchString(line) })
	case part.target:
		return false
	case variables && assignment.MatchString(before) && userPassword.MatchString(before):
		return password
	case variables && assigned.MatchString(before):
		return variable() && !used[assigned.FindStringSubmatch(before)[1]] && len(after) < 2
	case len(command) == 0 || slices.ContainsFunc(command, endsOptions) || slices.Contains(precommands, command[0]): // then it is a program or a file
		return false
	case userPassword.MatchString(before):
		return password
	case optionValue.MatchString(before): // a short form of --password-file has a path
		return len(after) < 2 && !strings.Contains(s[span.Start:span.End], "/") &&
			!noSecretOption.MatchString(before[2:]) && !codeOption.MatchString(unquoted(command[len(command)-1]))
	case secret(variableOption):
		return len(after) < 2 && (!strings.HasPrefix(before, "--env=") || unused(variableOption.FindStringSubmatch(before)[1]))
	case secret(queryValue):
		return true
	case command[0] == "docker" && command[len(command)-1] == "--env":
		return secret(settingValue) && unused(settingValue.FindStringSubmatch(before)[1])
	case command[0] == "kubectl" && command[len(command)-1] == "--from-literal":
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
	// The options of curl that take no value.
	curlFlags = regexp.MustCompile(`^(?:-[sSfLkviGOIN46Z#]+(?:X[A-Z]+)?|-X[A-Z]+|--(?:head|no-progress-meter|remote-name|silent|show-error|fail|fail-with-body|location|insecure|verbose|include|get|compressed))$`)
	// Words of a shell that a program follows.
	precommands = []string{".", "builtin", "cd", "command", "coproc", "eval", "exec", "nocorrect", "noglob", "source", "time"}
	programWord = regexp.MustCompile(`^[\w./~][\w./@%+:~-]*$`) // "A+=x" is an assignment in some shells, "-" a prefix
)

// program returns the words from the program on. variables says that a further
// NAME=value sets a variable: no program came yet, or only env.
func program(words []string) (command []string, variables bool) {
	if len(words) > 0 && words[0] == "sudo" {
		words = words[1:]
		for len(words) > 0 && slices.Contains([]string{"-E", "-H", "-n"}, words[0]) {
			words = words[1:]
		}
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
	if len(command) > 0 && command[0] == "env" {
		command = skip(command[1:])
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
	hereDoc    bool     // always the last part
}

var (
	// Without all that a shell expands or calculates, or that only some shells know.
	shellWord = regexp.MustCompile("^(?:[\\w./:=@%+,~-]|'[^'\\\\$`\\x00-\\x08\\x0b-\\x1f\\x7f]*'|\"[^\"\\\\$`\\x00-\\x08\\x0b-\\x1f\\x7f]*\")+")
	blanks    = regexp.MustCompile(`^(?:[ \t]+(?:\\\n[ \t]*)*)+`)
	joined    = regexp.MustCompile(`^[12]?>&[12](?:[ \t\n|]|$)`)
	redirect  = regexp.MustCompile(`^(?:[12]?>>?|<)[ \t]*`)
	document  = regexp.MustCompile(`^<<(-?)[ \t]*(?:'([\w.-]+)'|"([\w.-]+)"|([\w.-]+))(?:[ \t\n|]|$)`)
)

// readCommand returns the words of s if it is of this form, and false for all else:
//
//	[cd <directory> &&] <simple command> [| <reader> ...] [<one here-document>]
func readCommand(s string) (parts []shellPart, ok bool) {
	s = strings.TrimRight(s, " \t\n")
	var words, first []string // of this simple command, and of the one that has the here-document
	var doc []string
	changed, piped := false, false
	// fits says if the simple command may stand where it does.
	fits := func() bool {
		command, _ := program(words)
		return len(command) > 0 && programWord.MatchString(command[0]) && (!piped || slices.Contains(readers, command[0]) && !slices.ContainsFunc(words[:len(words)-len(command)], assignment.MatchString))
	}
	target, apart := false, true // a blank or an operator stands before
	for i := 0; i < len(s); {
		rest := s[i:]
		if found := blanks.FindString(rest); found != "" && (doc == nil || !strings.Contains(found, "\n")) {
			i, apart = i+len(found), true
			continue
		}
		mark := apart && !target && strings.IndexByte("<>12", rest[0]) >= 0
		switch {
		case target && strings.IndexByte("<>|&\n", rest[0]) >= 0:
			return nil, false
		case mark && joined.MatchString(rest):
			i, apart = i+strings.IndexByte(rest, '&')+2, false
		case mark && document.MatchString(rest):
			if doc != nil || piped {
				return nil, false
			}
			doc = document.FindStringSubmatch(rest)
			i, apart = i+len(strings.TrimRight(doc[0], " \t\n|")), false
		case mark && redirect.MatchString(rest) && !strings.HasPrefix(rest, "<<"):
			i, target = i+len(redirect.FindString(rest)), true
		case rest[0] == '|' && fits():
			if !piped {
				first = words
			}
			i, apart, piped, words = i+1, true, true, nil
		case strings.HasPrefix(rest, "&&") && !changed && !piped && doc == nil && len(words) == 2 && words[0] == "cd":
			i, apart, changed, words = i+2, true, true, nil
		case rest[0] == '\n' && doc != nil && fits():
			if !piped {
				first = words
			}
			return readDocument(s, i+1, doc, append(parts, shellPart{before: first, hereDoc: true}))
		default:
			word := shellWord.FindString(rest)
			if word == "" || word[0] == '=' || doc != nil && strings.Contains(word, "\n") {
				return nil, false
			}
			parts = append(parts, shellPart{start: i, end: i + len(word), before: words, target: target}) // words only grows
			if !target {
				words = append(words, word)
			}
			i, target, apart = i+len(word), false, false
		}
	}
	return parts, doc == nil && !target && fits()
}

// readDocument ends the last part of parts, the here-document that begins at
// start. Nothing may follow it.
func readDocument(s string, start int, doc []string, parts []shellPart) ([]shellPart, bool) {
	end, literal := doc[2]+doc[3]+doc[4], doc[4] == ""
	for i := start; i < len(s); {
		line, _, _ := strings.Cut(s[i:], "\n")
		next := i + len(line) + 1
		if doc[1] != "" {
			line = strings.TrimLeft(line, "\t")
		}
		if line == end {
			last := &parts[len(parts)-1]
			last.start, last.end = start, i
			return parts, next >= len(s) && (literal || !strings.ContainsAny(s[start:i], "\\$`"))
		}
		i = next
	}
	return nil, false
}

// usedNames returns every word of s that is not just set there.
func usedNames(s string) map[string]bool {
	used := map[string]bool{}
	for _, at := range name.FindAllStringIndex(s, -1) {
		if !strings.HasPrefix(s[at[1]:], "=") {
			used[s[at[0]:at[1]]] = true
		}
	}
	return used
}

// runsWord says whether a word, or the here-document, can be code that a visible
// program runs. That could run each hidden value, whatever it looks like.
func runsWord(s string, parts []shellPart) bool {
	return slices.ContainsFunc(parts, func(part shellPart) bool {
		command, _ := program(part.before)
		reads := len(command) > 0 && slices.Contains(readers, command[0])
		if part.hereDoc {
			return !reads
		}
		word := unquoted(s[part.start:part.end])
		if runsInput.MatchString(word) {
			return true
		}
		if len(command) > 0 && slices.Contains(runsNothing, command[0]) {
			return mayRun.MatchString(word)
		}
		return !reads && !plainWord.MatchString(word)
	})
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
