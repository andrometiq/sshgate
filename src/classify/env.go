package classify

import (
	"regexp"
	"slices"
	"strings"
)

// harmlessEnv lists the environment variables a read may be given as a leading
// KEY=VAL prefix (isHarmlessEnv adds LANG, LC_* and KUBECONFIG). Every other name makes the
// command a write. This was a list of dangerous names until 2026-12, and it
// always missed some: LESSKEY_CONTENT, GREP (zgrep runs it), PS4, CURL_HOME and
// WGETRC all run a command or write a file. Cited in
// docs/security-readonly-bypass.md (BLOCKER-3).
var harmlessEnv = map[string]bool{
	"TZ":              true,
	"TERM":            true,
	"COLUMNS":         true,
	"LINES":           true,
	"NO_COLOR":        true,
	"SYSTEMD_OFFLINE": true, // systemctl is-enabled answers from the unit files
}

// In other charsets a backslash can be the second byte of a character, so awk, sed
// and the shell of watch would read a text otherwise than we do.
var harmlessLocale = regexp.MustCompile(`(?i)^(?:|c|posix|[a-z_]+\.utf-?8)$`)

// isHarmlessEnv reports whether a leading KEY=VAL assignment leaves a read a
// read. A terminal name with a slash is a path to a file to load, and a
// kubeconfig is checked as the option --kubeconfig is.
func isHarmlessEnv(key, val string) bool {
	switch {
	case key == "LANG", strings.HasPrefix(key, "LC_"):
		return harmlessLocale.MatchString(val)
	case key == "KUBECONFIG":
		return !slices.ContainsFunc(strings.Split(val, ":"), isFedPath)
	}
	return harmlessEnv[key] && (key == "TZ" || strings.IndexByte(val, '/') < 0)
}

// envRule classifies `env` invocations. `env` is READ iff it is invoked
// with no args (prints the environment) or only with `KEY=VAL` assignments
// and no trailing wrapped command. The moment a non-assignment positional
// appears, `env` is acting as a wrapper — we recursively classify the
// wrapped command, and each assignment must be on the harmlessEnv list. Any
// `env` flag (`-i`, `-u`, `-S`, `--ignore-environment`, `--unset`,
// `--split-string`, `--chdir`, `--block-signal`, etc.) is treated as WRITE
// because each of them can smuggle execution or significantly change the
// wrapper's behavior. Cited as MAJOR-1 in docs/security-readonly-bypass.md.
func envRule(args []string) Kind {
	harmless := true
	for i, a := range args {
		if a == "--" {
			continue
		}
		if !isAssignment(a) {
			// The wrapped command (or an env flag, which is no known head).
			if !harmless {
				return KindWrite
			}
			return classifyWrapped(args[i:])
		}
		key, val, _ := strings.Cut(a, "=")
		harmless = harmless && isHarmlessEnv(key, val)
	}
	// No wrapped command: env only prints.
	return KindRead
}

// classifyWrapped classifies a command that a wrapper starts itself, without a
// shell (the part of `env KEY=VAL cmd args...` after the assignments). The
// words are final: nothing splits or expands them again.
func classifyWrapped(words []string) Kind {
	rule, ok := readAllowlist[words[0]]
	switch {
	case !ok:
		return KindWrite
	case rule == nil:
		return KindRead
	}
	return rule(words[1:])
}
