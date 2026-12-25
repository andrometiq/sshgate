package classify

import (
	"strings"
)

// This file reads a command line the way /bin/sh does, in ONE pass: quotes,
// escapes, redirects, separators and expansions are all seen by the same code.
// (Until 2026-12 four functions each tracked quotes on their own, and none of
// them knew comments, here-documents or $'..'. A quote in one of those opened a
// quote only for the classifier, which then swallowed the next command.)
//
// /bin/sh is dash on some hosts and bash on others. Where the two read a line
// differently, or where this parser does not know a construct, it refuses: the
// whole command is a write. Every construct it refuses is seen BEFORE the text
// that could be misread, so a refusal is never too late.

// Two bytes that cannot stand in a command (parseShell refuses them) mark what
// the shell puts into a word, so that a rule never takes it for plain text.
const (
	varMark  = '\x00' // before the name of a harmless variable (inertVars)
	globMark = '\x01' // before an unquoted * ? [
)

// word is one shell word after quote removal.
type word struct {
	text string
	raw  string // as written, with its quotes
	// live: the shell builds other text, or more than one word, out of this
	// one, so an argument rule cannot know what the program gets.
	live bool
}

// segment is one simple command, without its redirects.
type segment struct {
	text  string // as written
	words []word
}

// inertVars are the variables whose value is known to be harmless in an
// argument: no command that is a read can set them, they never start with a
// dash, and sshd or the shell always sets them. (An unset one, as HOSTNAME is
// in dash, takes its whole word away, and the next word gets another meaning:
// `curl -A $HOSTNAME -H -oFILE URL`.) $? $$ and $# are plain numbers.
var inertVars = map[string]bool{
	"HOME": true, "USER": true, "LOGNAME": true, "SHELL": true, "PATH": true,
	"PWD": true, "?": true, "$": true, "#": true,
}

// shown turns the text of a word back into something to print.
func shown(text string) string {
	return strings.NewReplacer(string(varMark), "$", string(globMark), "").Replace(text)
}

type shellParser struct {
	s     string
	i     int
	segs  []segment
	words []word
	start int // where the current segment starts
	// sealed is set after `&>`. For bash that is a redirect inside the command,
	// for dash the command ends at the `&`; with no word after the target both
	// mean the same.
	sealed bool
	bad    Reason
}

// parseShell splits cmd into its simple commands. If bad.Trigger is set, the
// command holds something that always needs approval or that is not understood.
func parseShell(cmd string) (segs []segment, bad Reason) {
	p := &shellParser{s: joinLines(cmd)}
	if strings.ContainsAny(p.s, string(varMark)+string(globMark)) {
		p.refuse("syntax", "control character")
	}
	// On a server with a charset like GBK the two are one character.
	for i := 1; i < len(cmd); i++ {
		if cmd[i] == '\\' && cmd[i-1] >= 0x80 {
			p.refuse("syntax", "\\")
		}
	}
	for p.bad.Trigger == "" && p.i < len(p.s) {
		switch c := p.s[p.i]; c {
		case ' ', '\t':
			p.i++
		case ';', '\n':
			p.endSegment()
			p.i++
			p.start = p.i
		case '|', '&':
			if c == '&' && p.peek(1) == '>' {
				p.i++
				p.redirect(true)
				p.sealed = true
				continue
			}
			p.endSegment()
			p.i++
			if n := p.peek(0); n == c || (c == '|' && n == '&') {
				p.i++
			}
			p.start = p.i
		case '#':
			if strings.Contains(cmd, "\\\n") {
				// joinLines knows no comments: a backslash at the end of one does
				// not join the next line to it, and a quote in one opens nothing.
				p.refuse("syntax", "#")
			}
			p.i = skipLine(p.s, p.i)
		case '(', ')':
			p.refuse("syntax", string(c))
		case '<', '>':
			p.redirect(false)
		default:
			p.argument()
		}
	}
	p.endSegment()
	return p.segs, p.bad
}

// joinLines removes backslash-newline as the shell does: everywhere but inside
// single quotes.
func joinLines(s string) string {
	if !strings.Contains(s, "\\\n") {
		return s
	}
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && quote != '\'' && i+1 < len(s):
			i++
			if s[i] != '\n' {
				b.WriteByte(c)
				b.WriteByte(s[i])
			}
			continue
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		}
		b.WriteByte(c)
	}
	return b.String()
}

// refuse records the first reason only.
func (p *shellParser) refuse(trigger, head string) {
	if p.bad.Trigger == "" {
		p.bad = Reason{Trigger: trigger, Head: head}
	}
}

// peek returns the byte n places on, or 0.
func (p *shellParser) peek(n int) byte {
	if p.i+n < len(p.s) {
		return p.s[p.i+n]
	}
	return 0
}

func (p *shellParser) endSegment() {
	if text := strings.TrimSpace(p.s[p.start:p.i]); text != "" {
		p.segs = append(p.segs, segment{text: text, words: p.words})
	}
	p.words, p.sealed = nil, false
}

// argument reads one word of the command, or the number in front of a redirect.
func (p *shellParser) argument() {
	w := p.word()
	if n := p.peek(0); n == '<' || n == '>' {
		if isAllDigits(w.raw) && len(w.raw) == 1 {
			return // the 2 of 2>&1
		}
		// 10>f is a descriptor for bash and a word for dash; {name}>f sets the
		// variable name in bash.
		if isAllDigits(w.raw) || strings.HasPrefix(w.raw, "{") {
			p.refuse("syntax", w.raw+string(n))
		}
	}
	if p.sealed {
		p.refuse("syntax", "&>")
	}
	p.words = append(p.words, w)
}

// word reads one shell word, up to an unquoted blank or operator.
func (p *shellParser) word() word {
	var w word
	var b strings.Builder
	start, depth, brace, glob := p.i, 0, false, false
loop:
	for p.i < len(p.s) && p.bad.Trigger == "" {
		c := p.s[p.i]
		switch c {
		case ' ', '\t', '\n', ';', '|', '&', '<', '>', '(', ')':
			break loop
		case '\\':
			if p.i+1 < len(p.s) {
				p.i++
			}
			b.WriteByte(p.s[p.i])
			p.i++
			continue
		case '\'':
			end := strings.IndexByte(p.s[p.i+1:], '\'')
			if end < 0 {
				p.refuse("syntax", "'")
				break loop
			}
			b.WriteString(p.s[p.i+1 : p.i+1+end])
			p.i += end + 2
			continue
		case '"':
			p.i++
			p.doubleQuoted(&w, &b)
			continue
		case '`':
			p.refuse("substitution", "")
			break loop
		case '$':
			p.dollar(&w, &b, false)
			continue
		case '{':
			depth++
			brace = true
		case '}':
			depth = max(0, depth-1) // in a}{1..2} the first one is text
		case ',':
			// {a,b} makes two words. bash also pairs the braces of {a}b,c}.
			w.live = w.live || brace
		case '.':
			w.live = w.live || (depth > 0 && p.peek(1) == '.') // {a..c}
		case '~':
			// ~sys is /dev on many systems. ~ and ~/ are $HOME.
			first := p.i == start || p.s[p.i-1] == '=' || p.s[p.i-1] == ':'
			n := p.peek(1)
			w.live = w.live || first && (isAwkIdentChar(n) || n == '+' || n == '-' || n == '.')
		case '*', '?', '[':
			b.WriteByte(globMark)
			glob = true
		}
		b.WriteByte(c)
		p.i++
	}
	w.text, w.raw = b.String(), p.s[start:p.i]
	if w.raw == "[" { // the command, not a pattern
		w.text = "["
	}
	// A file name could make another option out of -x*, or be one where the word
	// starts with the pattern. A login name could be the letters of -$USER.
	option, _, _ := strings.Cut(w.text, "=")
	if !strings.HasPrefix(option, "--") {
		option = w.text
	}
	w.live = w.live || glob && (w.text[0] == '-' || w.text[0] == globMark) ||
		option != "" && option[0] == '-' && strings.IndexByte(option, varMark) > 0
	return w
}

// doubleQuoted reads up to the closing quote. A backslash is dropped only in
// front of the four characters it escapes there: "a\,b" keeps it.
func (p *shellParser) doubleQuoted(w *word, b *strings.Builder) {
	for p.i < len(p.s) && p.bad.Trigger == "" {
		c := p.s[p.i]
		switch c {
		case '"':
			p.i++
			return
		case '\\':
			if n := p.peek(1); n == '$' || n == '`' || n == '"' || n == '\\' {
				p.i++
				c = n
			}
		case '`':
			p.refuse("substitution", "")
			return
		case '$':
			p.dollar(w, b, true)
			continue
		}
		b.WriteByte(c)
		p.i++
	}
	p.refuse("syntax", `"`)
}

// dollar reads one expansion. Only $NAME, ${NAME}, ${#NAME} and the operators
// - :- + :+ % %% # ## with a plain word are read. bash runs commands out of
// several others (${ cmd; }, ${x@P}, ${a[..]}, ${x:expr}, $[expr]).
func (p *shellParser) dollar(w *word, b *strings.Builder, quoted bool) {
	rest := p.s[p.i+1:]
	var name string
	n, plain := 0, true
	switch {
	case strings.HasPrefix(rest, "("):
		p.refuse("substitution", "")
		return
	case strings.HasPrefix(rest, "["), !quoted && (strings.HasPrefix(rest, "'") || strings.HasPrefix(rest, `"`)):
		p.refuse("syntax", "$"+rest[:1])
		return
	case strings.HasPrefix(rest, "{"):
		end := strings.IndexByte(rest, '}')
		if end < 0 || !plainExpansion(rest[1:end]) {
			p.refuse("syntax", "${")
			return
		}
		name, n = rest[1:end], end+1
		plain = name == varName(name)
	default:
		name = varName(rest)
		if name == "" && rest != "" && strings.IndexByte("?$#!@*-", rest[0]) >= 0 {
			name = rest[:1]
		}
		n = len(name)
	}
	if n == 0 {
		b.WriteByte('$') // a lone $ is itself
		p.i++
		return
	}
	if plain && inertVars[name] {
		b.WriteByte(varMark)
		b.WriteString(name)
	} else {
		w.live = true
		b.WriteString(p.s[p.i : p.i+1+n])
	}
	p.i += 1 + n
}

// varName returns the variable name (or the one digit) that s starts with.
func varName(s string) string {
	if s != "" && s[0] >= '0' && s[0] <= '9' {
		return s[:1]
	}
	i := 0
	for i < len(s) && isAwkIdentChar(s[i]) {
		i++
	}
	return s[:i]
}

// plainExpansion reports whether the text between ${ and } can only give text.
func plainExpansion(body string) bool {
	op := strings.TrimPrefix(body, "#")
	name := varName(op)
	if op = op[len(name):]; name == "" || op == "" {
		return name != ""
	}
	if body[0] == '#' {
		return false
	}
	for _, o := range []string{":-", ":+", "-", "+", "%%", "%", "##", "#"} {
		if strings.HasPrefix(op, o) {
			return strings.Trim(op[len(o):], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:,=%+*?-") == ""
		}
	}
	return false
}

// redirect reads a redirect, wherever it stands in the command; it is never one
// of the words. Reading from a file, joining or closing descriptors (2>&1) and
// the discard/stream sinks are fine, everything else writes. The target is a
// whole shell word: >/dev/null"x" writes to /dev/nullx.
func (p *shellParser) redirect(both bool) {
	op := p.s[p.i]
	p.i++
	dup := false
	switch n := p.peek(0); {
	case n == '(':
		p.refuse("substitution", "")
	case op == '<' && n == '<':
		p.refuse("syntax", "<<")
	case op == '<' && n == '>': // creates the file
		p.refuse("redirect", "")
	case n == '&' && !both:
		dup = true
		p.i++
	case op == '>' && n == '>':
		p.i++
	}
	for p.peek(0) == ' ' || p.peek(0) == '\t' {
		p.i++
	}
	if p.peek(0) == '#' {
		p.refuse("syntax", "#")
	}
	if p.bad.Trigger != "" {
		return
	}
	target := p.word()
	ok := false
	switch {
	case dup:
		ok = isAllDigits(target.raw) || target.raw == "-"
	case op == '<':
		// bash opens a socket for these two, and 1< makes it the output.
		var file string
		file, ok = fromRoot(target.text)
		ok = ok && target.raw != "" && !target.live && strings.IndexByte(file, globMark) < 0 &&
			!strings.HasPrefix(file, "dev/tcp/") && !strings.HasPrefix(file, "dev/udp/")
	case !target.live:
		ok = target.text == "/dev/null" || target.text == "/dev/stdout" || target.text == "/dev/stderr"
	}
	switch {
	case ok:
	case op == '<' && !dup:
		p.refuse("redirect", "<")
	default:
		p.refuse("redirect", "")
	}
}

// isAllDigits reports whether t is a non-empty run of ASCII digits.
func isAllDigits(t string) bool {
	return t != "" && strings.Trim(t, "0123456789") == ""
}

// skipLine returns the index of the next newline, or the end of s.
func skipLine(s string, i int) int {
	if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
		return i + n
	}
	return len(s)
}
