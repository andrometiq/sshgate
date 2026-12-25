package classify

import (
	"slices"
	"strings"
)

// findRule: `find` is read unless it has -delete, an -exec* primitive, or
// a file-writing action (`-fprint`, `-fprintf`, `-fprint0`, `-fls`) or an
// interactive exec (`-ok`, `-okdir`). Conservative: ANY `-fprint*` arg
// is a write. Cited as BLOCKER-2 in
// docs/security-readonly-bypass.md.
func findRule(args []string) Kind {
	for _, a := range args {
		switch a {
		case "-delete", "-exec", "-execdir", "-ok", "-okdir",
			"-fprint", "-fprintf", "-fprint0", "-fls":
			return KindWrite
		}
		// Defensive: any future `-fprint*` variant (or abbreviation) is
		// also a write — find writes files for the whole `-fprint*` family.
		if strings.HasPrefix(a, "-fprint") {
			return KindWrite
		}
	}
	return KindRead
}

var sedOptions = options{
	flags:      "Ensruz",
	values:     "el",
	long:       "debug help null-data quiet regexp-extended separate silent unbuffered version zero-terminated",
	longValues: "expression line-length",
}

// sedRule: `sed` is read iff every option is on the sedOptions list and every
// command of the script is one that sedReads knows. In-place editing (-i, and
// -I on BSD) and a script from a file (-f), which we cannot see, are not on the
// list. sed joins several -e scripts with newlines, and so do we. Cited as
// BLOCKER-1 in docs/security-readonly-bypass.md.
func sedRule(args []string) Kind {
	found, operands, ok := sedOptions.parse(args, false)
	if !ok {
		return KindWrite
	}
	var scripts []string
	for _, o := range found {
		if o.name == "e" || o.name == "expression" {
			scripts = append(scripts, o.value)
		}
	}
	if len(scripts) == 0 && len(operands) > 0 {
		scripts = operands[:1]
	}
	return readIf(sedReads(strings.Join(scripts, "\n")))
}

// sedReads parses a sed script and reports whether all of its commands only
// print or edit text in memory. The commands that run a command (e, s///e) or
// write a file (w, W, s///w) are not known here; r and R, which only read one,
// are left out as before. A script that does not parse is not a read: this was a search for dangerous letters until
// 2026-12, and `1!w x`, `/o/Iw x` and `sxoxbxw x` passed it.
func sedReads(s string) bool {
	if strings.ContainsAny(s, string(varMark)+string(globMark)) {
		return false // the shell puts text into the script
	}
	depth := 0
	for i := 0; ; {
		for i < len(s) && strings.IndexByte(" \t\n;", s[i]) >= 0 {
			i++
		}
		if i >= len(s) {
			return depth == 0
		}
		if s[i] == '#' {
			i = skipLine(s, i)
			continue
		}
		// [address[,address]][!]
		if i = sedAddress(s, i, false); i < 0 {
			return false
		}
		i = skipBlanks(s, i)
		if i < len(s) && s[i] == ',' {
			first := skipBlanks(s, i+1)
			if i = sedAddress(s, first, true); i <= first {
				return false
			}
			i = skipBlanks(s, i)
		}
		if i < len(s) && s[i] == '!' {
			i = skipBlanks(s, i+1)
		}
		if i >= len(s) {
			return false
		}
		c := s[i]
		i++
		switch c {
		case '{':
			depth++
			continue
		case '}':
			if depth--; depth < 0 {
				return false
			}
		case '=', 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', 'F':
		case 'l', 'q', 'Q':
			i = skipBlanks(s, i)
			for i < len(s) && s[i] >= '0' && s[i] <= '9' {
				i++
			}
		case ':', 'b', 't', 'T':
			i = skipBlanks(s, i)
			for i < len(s) && (isAwkIdentChar(s[i]) || s[i] == '.' || s[i] == '-') {
				i++
			}
		case 'a', 'i', 'c':
			// The text is the rest of the line. With a backslash in it the text
			// goes on, in ways seds differ on.
			end := skipLine(s, i)
			if strings.IndexByte(s[i:end], '\\') >= 0 {
				return false
			}
			i = end
			continue
		case 's', 'y':
			if i >= len(s) || !isSedDelimiter(s[i]) {
				return false
			}
			d := s[i]
			if i = sedUntil(s, i+1, d, c == 's'); i < 0 {
				return false
			}
			if i = sedUntil(s, i, d, false); i < 0 {
				return false
			}
			for c == 's' && i < len(s) && strings.IndexByte("gpiImM0123456789", s[i]) >= 0 {
				i++
			}
		default:
			return false
		}
		// The command must end here.
		if i = skipBlanks(s, i); i < len(s) && strings.IndexByte(";\n}#", s[i]) < 0 {
			return false
		}
	}
}

func skipBlanks(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// sedAddress returns the index after the address at i, i itself if there is
// none, or -1 if it does not parse. second allows the forms +N and ~N.
func sedAddress(s string, i int, second bool) int {
	digits := func(i int) int {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	if i >= len(s) {
		return i
	}
	switch c := s[i]; {
	case c == '$':
		return i + 1
	case c >= '0' && c <= '9':
		if i = digits(i); i < len(s) && s[i] == '~' { // first~step
			i = digits(i + 1)
		}
	case second && (c == '+' || c == '~'):
		i = digits(i + 1)
	case c == '/' || c == '\\':
		if c == '\\' { // \cREGEXc
			if i++; i >= len(s) || !isSedDelimiter(s[i]) {
				return -1
			}
		}
		if i = sedUntil(s, i+1, s[i], true); i < 0 {
			return -1
		}
		for j := i; j < len(s); { // the flags I and M, also after blanks
			if j = skipBlanks(s, j); j < len(s) && (s[j] == 'I' || s[j] == 'M') {
				j++
				i = j
				continue
			}
			break
		}
	}
	return i
}

// isSedDelimiter: sed takes nearly any character, a letter too (`sxaxbx`). A
// bracket is refused, as seds differ on it.
func isSedDelimiter(c byte) bool {
	return c > ' ' && c < 0x7f && c != '\\' && c != '[' && c != ']'
}

// sedUntil returns the index after the next delimiter d, or -1. In a regex a
// delimiter inside a bracket expression is an ordinary character (`s/[^/]*$//`).
func sedUntil(s string, i int, d byte, regex bool) int {
	for i >= 0 && i < len(s) {
		switch c := s[i]; {
		case c == d:
			return i + 1
		case c == '\n':
			return -1
		case c == '\\':
			i += 2
		case c == '[' && regex:
			i = sedBracket(s, i, d)
		default:
			i++
		}
	}
	return -1
}

// sedBracket returns the index after the bracket expression at i, or -1. It
// refuses what seds read differently: `\]`, classes other than [:name:], and a
// delimiter in the same expression as a class.
func sedBracket(s string, i int, d byte) int {
	i++
	if i < len(s) && s[i] == '^' {
		i++
	}
	if i < len(s) && s[i] == ']' {
		i++
	}
	class, delimiter := false, false
	for i < len(s) {
		rest := s[i+1:]
		switch c := s[i]; {
		case c == ']':
			if class && delimiter {
				return -1
			}
			return i + 1
		case c == '\n', c == '\\' && strings.HasPrefix(rest, "]"):
			return -1
		case c == '[' && rest != "" && strings.IndexByte(":.=", rest[0]) >= 0:
			end := strings.Index(rest, ":]")
			if end < 1 || strings.Trim(rest[1:end], "abcdefghijklmnopqrstuvwxyz") != "" {
				return -1
			}
			class = true
			i += end + 2
		case c == d:
			delimiter = true
		}
		i++
	}
	return -1
}

var awkOptions = options{
	flags:  "PSVbnr",
	values: "Fv",
	long:   "assign characters-as-bytes csv field-separator non-decimal-data posix re-interval sandbox traditional version",
}

// awkRule: `awk` is read iff every option is on the awkOptions list and the
// program neither runs a command nor writes a file. The options that take a
// program from a file (-f, -E, -i, -l, -W) or write one (-o, -p, -d, -D) are
// not listed. The program is the first operand; the words after it are files
// and assignments. Cited as BLOCKER-4 in docs/security-readonly-bypass.md.
//
// Some awks skip an option word that they don't know as a whole. After -bv or
// --assign they would take the value for the program; --assign=VALUE is one word.
func awkRule(args []string) Kind {
	_, operands, ok := awkOptions.parse(args, true)
	for _, a := range args[:len(args)-len(operands)] {
		if a == "--assign" || a == "--field-separator" ||
			len(a) > 2 && a[0] == '-' && strings.IndexByte("-Fv", a[1]) < 0 && strings.ContainsAny(a, "Fv") {
			return KindWrite
		}
	}
	return readIf(ok && (len(operands) == 0 || !awkProgIsDangerous(operands[0])))
}

// awkProgIsDangerous reports whether the program can run a command or write a
// file, or cannot be read:
//   - system(), getline, and every single `|` (awkCode refuses all three)
//   - `@`: @load, @include and @f(), a call to the function NAMED BY f
//   - `>` followed (after any whitespace) by a `"` or `(` — redirect to a
//     file or a parenthesized filename; `>>` (append) is always a redirect.
//     A bare `>` between expressions (`$3>100`, `$3 > 100`) is a COMPARISON
//     and must stay READ
//   - a top-level `>` in a print statement, also to a variable
func awkProgIsDangerous(prog string) bool {
	if strings.ContainsAny(prog, string(varMark)+string(globMark)) {
		return true // the shell puts text into the program
	}
	code, ok := awkCode(prog)
	return !ok || strings.Contains(code, ">>") || redirectsToFileOrPipe(code) || awkProgHasPrintRedirect(code)
}

// awkRegexAfter are the keywords after which a `/` starts a regex.
var awkRegexAfter = strings.Fields("delete do else exit in print printf return")

// awkCode returns prog without its comments, with "" for every string and 0 for
// every regex, so that a quote, a `>` or a `(` in one of those cannot mislead
// the checks above. ok is false if the program calls out, or if its text is not
// understood: a `/` is a division after an operand and starts a regex
// elsewhere, and where awks could differ on that it is refused.
func awkCode(prog string) (code string, ok bool) {
	const (
		regex = iota // what a `/` would be here
		division
		unclear
	)
	var out strings.Builder
	var parens []bool // for each open one: does it belong to if, while, for, switch?
	slash, last := regex, ""
	for i := 0; i < len(prog); {
		c := prog[i]
		next := byte(0)
		if i+1 < len(prog) {
			next = prog[i+1]
		}
		switch {
		case c == ' ' || c == '\t':
			out.WriteByte(' ')
			i++
			continue
		case c == '\\' && next == '\n':
			out.WriteByte(' ')
			i += 2
			continue
		case c == '#':
			i = skipLine(prog, i)
			continue
		case c == '\n':
			// After these a statement goes on in the next line.
			if t := strings.TrimRight(out.String(), " "); t != "" && strings.IndexByte(",&|?:", t[len(t)-1]) >= 0 {
				c = ' '
			}
			slash = regex
		case c == '"':
			end := awkSkipString(prog, i)
			if end == i || prog[end] != '"' || strings.Contains(prog[i:end], "\n") {
				return "", false
			}
			out.WriteString(`""`)
			i, slash, last = end+1, division, ""
			continue
		case c == '/' && (slash == unclear || slash == division && next == '='):
			// gawk reads `1/=a;/` as 1 and a regex. Only without another `/`
			// is it surely a division.
			if strings.IndexByte(prog[i+1:], '/') >= 0 {
				return "", false
			}
			slash = regex
		case c == '/' && slash == regex:
			end := awkRegexEnd(prog, i+1)
			if end < 0 {
				return "", false
			}
			out.WriteString(" 0 ")
			i, slash, last = end, division, ""
			continue
		case c >= '0' && c <= '9', c == '.':
			if i = awkNumberEnd(prog, i); i < 0 {
				return "", false
			}
			out.WriteString(" 0 ") // `print.5` is the word print and a number
			slash, last = division, ""
			continue
		case isAwkIdentChar(c):
			start := i
			for i < len(prog) && isAwkIdentChar(prog[i]) {
				i++
			}
			last = prog[start:i]
			switch {
			case last == "system" || last == "getline":
				return "", false
			case last == "length", last == "case": // `length / 2` or `length /re/`; `case` is a name in mawk
				slash = unclear
			case slices.Contains(awkRegexAfter, last):
				slash = regex
			default:
				slash = division
			}
			out.WriteString(" " + last + " ")
			continue
		case c == '(':
			parens = append(parens, slices.Contains([]string{"if", "while", "for", "switch"}, last))
			slash = regex
		case c == ')':
			if len(parens) == 0 {
				return "", false
			}
			slash = division
			if parens[len(parens)-1] {
				slash = unclear // `if (x) /re/`
			}
			parens = parens[:len(parens)-1]
		case c == ']':
			slash = division
		case c == '$':
			slash = unclear
		case (c == '+' || c == '-' || c == '|') && next == c:
			out.WriteByte(c)
			i++
			if slash = unclear; c == '|' {
				slash = regex
			}
		case strings.IndexByte("{}[;,+-*/%^!~=<>&?:", c) >= 0:
			slash = regex
		default: // @, a single |, and anything that is not awk
			return "", false
		}
		out.WriteByte(c)
		i++
		last = ""
	}
	return out.String(), true
}

// awkNumberEnd returns the index after the number at i, or -1 if a letter
// follows it: awk reads `1e3system(c)` as a number and a call.
func awkNumberEnd(prog string, i int) int {
	digits := func(i int, more string) int {
		for i < len(prog) && strings.IndexByte("0123456789"+more, prog[i]) >= 0 {
			i++
		}
		return i
	}
	i = digits(i, ".")
	if i+1 < len(prog) && (prog[i] == 'e' || prog[i] == 'E') {
		j := i + 1
		if prog[j] == '+' || prog[j] == '-' {
			j++
		}
		if end := digits(j, ""); end > j {
			i = end
		}
	}
	if i < len(prog) && isAwkIdentChar(prog[i]) {
		return -1
	}
	return i
}

// awkRegexEnd returns the index after the `/` that ends the regex at i, or -1.
// A `/` inside a bracket expression ends the regex for some awks only.
func awkRegexEnd(prog string, i int) int {
	in := false
	for ; i < len(prog); i++ {
		rest := prog[i+1:]
		switch prog[i] {
		case '\n':
			return -1
		case '\\':
			if i++; strings.HasPrefix(rest, "\n") {
				return -1
			}
		case '[':
			switch {
			case !in:
				in = true
				if strings.HasPrefix(rest, "^") {
					i, rest = i+1, rest[1:]
				}
				if strings.HasPrefix(rest, "]") {
					i++
				}
			case strings.HasPrefix(rest, ":"):
				end := strings.Index(rest, ":]")
				if end < 1 || strings.Trim(rest[1:end], "abcdefghijklmnopqrstuvwxyz") != "" {
					return -1
				}
				i += end + 2
			}
		case ']':
			in = false
		case '/':
			if in {
				return -1
			}
			return i + 1
		}
	}
	return -1
}

// awkProgHasPrintRedirect reports whether prog has a print/printf statement
// with a TOP-LEVEL output redirect (`>`/`>>`) or pipe (`|`) — awk's file-write
// and command-exec primitives — INCLUDING a target reached through a variable
// (`print x > f`, `print x | c`). It matches awk's own grammar: an
// unparenthesized `>`/`|` in a print statement IS a redirect, while the same
// operator inside parens (`print ($3 > 100)`) or outside any print (`$3>100`)
// is a comparison / logical-or and stays READ. String literals are skipped so
// a `>` inside a printed string is not mistaken for a redirect.
func awkProgHasPrintRedirect(prog string) bool {
	for i := 0; i < len(prog); i++ {
		if prog[i] == '"' {
			i = awkSkipString(prog, i)
			continue
		}
		kwLen := 0
		if awkWordAt(prog, i, "printf") {
			kwLen = 6
		} else if awkWordAt(prog, i, "print") {
			kwLen = 5
		}
		if kwLen == 0 {
			continue
		}
		found, end := awkPrintStmtRedirects(prog, i+kwLen)
		if found {
			return true
		}
		i = end
	}
	return false
}

// awkPrintStmtRedirects scans a single print/printf statement starting just
// past the keyword and reports whether it has a top-level (paren-depth 0)
// redirect/pipe, plus the index where the statement ended.
func awkPrintStmtRedirects(prog string, start int) (bool, int) {
	depth := 0
	for j := start; j < len(prog); j++ {
		switch c := prog[j]; c {
		case '"':
			j = awkSkipString(prog, j)
		case '{':
			return false, j // no print statement goes on over a block
		case '(', '[':
			depth++
		case ')', ']':
			if depth > 0 {
				depth--
			}
		case '}':
			if depth > 0 {
				depth--
			} else {
				return false, j // the enclosing block ends the statement
			}
		case ';', '\n':
			if depth == 0 {
				return false, j
			}
		case '>':
			// `>` / `>>` redirect, but NOT `>=` (comparison).
			if depth == 0 && (j+1 >= len(prog) || prog[j+1] != '=') {
				return true, j
			}
		case '|':
			// single `|` pipe-to-command, but NOT `||` (logical or).
			if depth == 0 &&
				(j == 0 || prog[j-1] != '|') &&
				(j+1 >= len(prog) || prog[j+1] != '|') {
				return true, j
			}
		}
	}
	return false, len(prog)
}

// awkSkipString returns the index of the closing quote of the string literal
// opening at i (prog[i] == '"'), honoring backslash escapes, or the last
// index if unterminated.
func awkSkipString(prog string, i int) int {
	for j := i + 1; j < len(prog); j++ {
		if prog[j] == '\\' {
			j++
			continue
		}
		if prog[j] == '"' {
			return j
		}
	}
	return len(prog) - 1
}

// awkWordAt reports whether word sits at prog[i] on awk identifier boundaries
// (so `print` matches the keyword but not the `print` in `sprintf`/`printable`).
func awkWordAt(prog string, i int, word string) bool {
	if i+len(word) > len(prog) || prog[i:i+len(word)] != word {
		return false
	}
	if i > 0 && isAwkIdentChar(prog[i-1]) {
		return false
	}
	if i+len(word) < len(prog) && isAwkIdentChar(prog[i+len(word)]) {
		return false
	}
	return true
}

var uniqOptions = options{
	flags:      "0123456789Dcdiuz",
	values:     "fsw",
	long:       "all-repeated count group help ignore-case repeated unique version zero-terminated",
	longValues: "check-chars skip-chars skip-fields",
}

// uniqRule: GNU `uniq [OPTION]... [INPUT [OUTPUT]]` writes its SECOND
// operand as an OUTPUT FILE — `uniq in out` clobbers `out` (2026-06-14
// red-team). READ for 0 or 1 operand; WRITE for more. `-` (stdin) and every
// word after `--` is an operand. A pattern can match two files.
func uniqRule(args []string) Kind {
	_, files, ok := uniqOptions.parse(args, false)
	return readIf(ok && len(files) < 2 && strings.IndexByte(strings.Join(files, ""), globMark) < 0)
}

// redirectsToFileOrPipe reports whether prog contains a `>` output redirect
// (as opposed to a `>` comparison operator). A `>` is a redirect when the
// next non-whitespace byte is a `"` (string-literal filename) or `(` (a
// parenthesized filename expression). `>=` is a comparison and is skipped.
func redirectsToFileOrPipe(prog string) bool {
	for i := 0; i < len(prog); i++ {
		if prog[i] != '>' {
			continue
		}
		j := i + 1
		// `>=` is the comparison operator, never a redirect.
		if j < len(prog) && prog[j] == '=' {
			continue
		}
		for j < len(prog) && (prog[j] == ' ' || prog[j] == '\t') {
			j++
		}
		if j < len(prog) && (prog[j] == '"' || prog[j] == '(') {
			return true
		}
	}
	return false
}

// isAwkIdentChar reports whether c can appear inside an awk identifier
// (letters, digits, underscore).
func isAwkIdentChar(c byte) bool {
	return c == '_' ||
		(c >= 'a' && c <= 'z') ||
		(c >= 'A' && c <= 'Z') ||
		(c >= '0' && c <= '9')
}

// sortRule: `sort` is read unless it writes its output to a file via
// `-o FILE` / `-oFILE` / `--output FILE` / `--output=FILE`. `sort` was
// previously a nil (always-READ) allowlist entry, so `sort -o /etc/x in`
// — a clobbering write — ran unsigned on a read-only server.
//
// GNU sort also accepts the output file bundled after argless short flags:
// `sort -no OUT`, `-ro`, `-uo`, `-bo`, `-zo`, `-rno` all set the output file
// and clobber OUT, yet classified READ because the old check only looked at
// `-o`-prefixed args. We scan each `-...` short-flag bundle for an `o`,
// mirroring sedRule's `i` scan, stopping at the first value-consuming short
// flag (`k`, `t`, `S`, `T`) — those consume the rest of the bundle as
// their VALUE, so a subsequent `o` is data (a key/separator/size), not the
// output flag. `sort -ko2`, `-to`, `-So` therefore stay READ. Cited by the
// 2026-06-14 adversarial review.
func sortRule(args []string) Kind {
	for _, a := range args {
		// `--output FILE` / `--output=FILE` writes (clobbers) FILE, and
		// `--compress-program PROG` EXECS PROG to (de)compress the temp files
		// it spills under -S/large input (`--compress-program=/bin/sh` is
		// unsigned arbitrary exec, not just a file write; 2026-06-15 rig hunt).
		// GNU sort accepts ANY unambiguous prefix, so `--o`/`--out`/`--outp`
		// all mean `--output` and `--compr`/`--compress` mean
		// `--compress-program` — match by abbreviation, not exact token.
		if matchesAbbrev(a, "output", "compress-program") {
			return KindWrite
		}
		// The short -o, alone, bundled (-no) or with the file glued on.
		if hasShort(a, "o", "STkt") {
			return KindWrite
		}
	}
	return KindRead
}
