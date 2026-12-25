package classify

import (
	"strings"
)

// Kind is the classification of a shell command for the SSHGate gate.
type Kind int

const (
	// KindUnknown means the input did not contain any executable command
	// (empty, whitespace, or non-printable). Callers should treat this as
	// an input error rather than routing it through the gate.
	KindUnknown Kind = iota

	// KindRead means the command only reads or observes state and may run
	// without an operator signature.
	KindRead

	// KindWrite means the command may mutate state and therefore requires
	// a valid SSHGATE_SIG signature from signer.
	KindWrite
)

// String reports the lowercase name of the Kind: "unknown", "read", or
// "write". Unknown values render as "unknown" so log lines stay readable.
func (k Kind) String() string {
	switch k {
	case KindRead:
		return "read"
	case KindWrite:
		return "write"
	default:
		return "unknown"
	}
}

// Classify reports whether cmd is a read or write command per the spec's
// "Command Classification" rules. The classifier is fail-safe: writing
// redirects, sudo prefixes, command substitution, shell syntax it does not
// read and unknown binaries all return KindWrite, and one write segment makes
// the whole line a write. Empty or whitespace-only input returns KindUnknown.
func Classify(cmd string) Kind {
	kind, _ := Explain(cmd)
	return kind
}

// hasPrintable reports whether s contains at least one non-whitespace,
// non-null byte.
func hasPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0 || c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		return true
	}
	return false
}

// classifySegment classifies one simple command. It checks any leading
// environment-variable assignments, returns KindWrite for sudo or unknown
// heads, and otherwise applies the per-command argument rules. alone is false
// if the line holds other commands too.
func classifySegment(words []word, alone bool) (Kind, Reason) {
	i := 0
	for i < len(words) && isAssignment(words[i].raw) {
		if key, val, _ := strings.Cut(words[i].text, "="); !isHarmlessEnv(key, val) {
			return KindWrite, Reason{Trigger: "env-var", Head: key}
		}
		i++
	}
	if i >= len(words) {
		if i > 0 && !alone {
			// It sets a shell variable for the commands after it.
			key, _, _ := strings.Cut(words[i-1].text, "=")
			return KindWrite, Reason{Trigger: "env-var", Head: key}
		}
		return KindUnknown, Reason{}
	}
	head, args := shown(words[i].text), words[i+1:]
	if head == "" && len(args) == 0 { // `''` is no command
		return KindUnknown, Reason{}
	}

	// sudo always means write, regardless of what it wraps.
	if head == "sudo" {
		return KindWrite, Reason{Trigger: "sudo", Head: head}
	}
	rule, ok := readAllowlist[words[i].text]
	if !ok {
		return KindWrite, Reason{Trigger: "unknown-head", Head: head}
	}
	if rule == nil {
		return KindRead, Reason{}
	}
	texts := make([]string, len(args))
	for j, w := range args {
		if w.live {
			return KindWrite, Reason{Trigger: "expansion", Head: w.raw}
		}
		texts[j] = w.text
	}
	if rule(texts) != KindRead {
		return KindWrite, Reason{Trigger: "rule", Head: head}
	}
	return KindRead, Reason{}
}

// isAssignment reports whether tok is a leading KEY=VALUE env assignment.
func isAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		if !(c == '_' ||
			(c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// argRule narrows a head command from "read by default" to KindWrite when
// specific argument patterns appear (e.g. `sed -i`, `find -delete`).
// A nil rule means "always read."
//
// A rule gets the words after quote removal. varMark and globMark (shell.go)
// stand in them for what the shell fills in; words it cannot know at all never
// reach a rule.
type argRule func(args []string) Kind

// readAllowlist maps a command's head to its argument rule (or nil if
// every invocation is read-only). Anything not in this map is KindWrite.
var readAllowlist = map[string]argRule{
	// File inspection.
	"cat":      nil,
	"less":     lessRule,
	"more":     nil,
	"head":     nil,
	"tail":     nil,
	"wc":       nil,
	"file":     fileRule, // -C/--compile writes a .mgc file (C1)
	"stat":     nil,
	"readlink": nil,

	// Directory + path lookup.
	"ls":      nil,
	"find":    findRule,
	"locate":  nil,
	"which":   nil,
	"whereis": nil,

	// Text processing.
	"grep":  nil,
	"egrep": nil,
	"fgrep": nil,
	"awk":   awkRule,
	"sed":   sedRule,
	"sort":  sortRule,
	"uniq":  uniqRule,
	"diff":  nil,
	"comm":  nil,
	// Text filters (print to stdout; no write flag).
	"jq": nil, "cut": nil, "tr": nil, "column": nil, "nl": nil, "tac": nil, "rev": nil,
	"zcat": nil, "zgrep": nil, "zdiff": nil,
	// Hashes (print digests; no write-to-file flag).
	"md5sum": nil, "sha1sum": nil, "sha256sum": nil, "sha512sum": nil, "cksum": nil, "b2sum": nil,
	// Path lookup (print; no write).
	"realpath": nil, "basename": nil, "dirname": nil,

	// System status.
	"df":     nil,
	"du":     nil,
	"free":   nil,
	"uptime": nil,
	"uname":  nil,
	// System probes (print; no write).
	"lscpu": nil, "lsblk": nil, "nproc": nil, "vmstat": nil, "iostat": nil, "mpstat": nil, "getent": nil,
	// Shell predicates (evaluate only; no side effect).
	"type": nil, "test": nil, "[": nil,
	// Probe utilities with a write form (arg-gated; see rules_probe.go).
	"tree": treeRule, "crontab": crontabRule, "sysctl": sysctlRule, "mount": mountRule,
	"command": commandRule, "ulimit": ulimitRule, "history": historyRule,
	// "watch": wired in init() (recursive wrapper, like env).
	// Interpreter version probe ONLY (razor-narrow; everything else WRITE).
	"python":      interpreterVersionRule("-V", "--version"),
	"python2":     interpreterVersionRule("-V", "--version"),
	"python3":     interpreterVersionRule("-V", "--version"),
	"node":        interpreterVersionRule("-v", "--version"),
	"nodejs":      interpreterVersionRule("-v", "--version"),
	"perl":        interpreterVersionRule("-v", "-V", "--version"),
	"ruby":        interpreterVersionRule("--version"),
	"hostname":    hostnameRule,
	"whoami":      nil,
	"id":          nil,
	"groups":      nil,
	"date":        dateRule,
	"timedatectl": timedatectlRule,
	// `env` is special: it is allowed as a read-only print-the-environment
	// command, but with any positional argument it acts as a wrapper for
	// another command. envRule recursively classifies the wrapped command
	// against this same map, so we wire it up in init() below to avoid
	// an initialization cycle.
	"env":      nil,
	"printenv": nil,
	// Pure-output builtins: spec lists `echo/cat/tee with redirects` under
	// write. Top-level redirect detection runs before head lookup, so a
	// bare `echo done` reaches this map and is correctly a read.
	"echo":   nil,
	"printf": nil,
	"true":   nil,
	"false":  nil,

	// Process + network introspection.
	"ps": nil,
	// htop is not here: it has no batch mode and takes its keys from a pipe, one
	// of which kills a process. `top -b` covers the read.
	"top":        nil,
	"pgrep":      nil,
	"lsof":       nil,
	"ss":         ssRule,
	"netstat":    nil,
	"ip":         ipRule,
	"ifconfig":   ifconfigRule,
	"ping":       nil,
	"dig":        nil,
	"nslookup":   nil,
	"traceroute": nil,
	"curl":       curlRule,
	"wget":       wgetRule,

	// Logs / who.
	"journalctl": journalctlRule,
	"dmesg":      dmesgRule,
	"last":       nil,
	"lastlog":    lastlogRule,
	"w":          nil,
	"who":        nil,

	// Subcommand-gated heads.
	"systemctl": systemctlRule,
	"service":   serviceRule,
	"docker":    dockerRule,
	"git":       gitRule,
	"kubectl":   kubectlRule,

	// Package managers default to write; only their query subcommands are read.
	// (Spec lists them under write; corpus has no read-side example for them.)
}

func init() {
	// Wire envRule into the allowlist after the map literal is initialized.
	// envRule recursively reads readAllowlist, which would be an
	// initialization cycle if expressed directly in the literal.
	readAllowlist["env"] = envRule
	// watchRule recurses into readAllowlist too (it classifies the wrapped
	// command), so wire it here for the same reason.
	readAllowlist["watch"] = watchRule
}

// firstNonFlag returns the first arg that doesn't start with '-', or "".
func firstNonFlag(args []string) string {
	for _, a := range args {
		if a == "" || strings.HasPrefix(a, "-") {
			continue
		}
		return a
	}
	return ""
}

// hasEqValue reports whether arg is a `--flag=VALUE` long option (contains an
// `=` after the `--`).
func hasEqValue(arg string) bool {
	if !strings.HasPrefix(arg, "--") {
		return false
	}
	return strings.IndexByte(arg[2:], '=') >= 0
}

// eqValue returns the VALUE part of a `--flag=VALUE` long option (everything
// after the first `=`), or "" if there is no `=`.
func eqValue(arg string) string {
	if eq := strings.IndexByte(arg, '='); eq >= 0 {
		return arg[eq+1:]
	}
	return ""
}

// matchesAbbrev reports whether arg is a GNU `--long` option that abbreviates
// (or fully names) one of the dangerous long-option stems in opts. GNU
// getopt_long accepts ANY non-empty unambiguous prefix of a long option, so a
// rule that matched a dangerous flag only by its exact spelling let the
// abbreviated form fall through to KindRead and run unsigned. This helper
// closes that gap by treating arg as a WRITE marker if its option name is a
// prefix of any dangerous stem.
//
// Rules:
//   - arg must begin with `--` (a GNU long option). Single-dash and bundled
//     short flags are handled by each rule's own short-flag logic.
//   - any `=VALUE` suffix is stripped first; only the option NAME is matched.
//   - the option name must be non-empty (bare `--` / `--=x` never match).
//   - a match is: the option name is a prefix of a dangerous stem (so `--clea`
//     matches `clear`, `--output` matches `output`). Fail-safe: a name that is
//     a prefix of EITHER a dangerous or a benign option is still classified
//     WRITE here when it matches a dangerous stem — getopt would reject a
//     genuinely ambiguous prefix anyway, and routing it through the gate is the
//     safe default. Callers pass ONLY the known-dangerous stems so benign reads
//     are not over-classified.
func matchesAbbrev(arg string, opts ...string) bool {
	if !strings.HasPrefix(arg, "--") {
		return false
	}
	body := arg[2:]
	if eq := strings.IndexByte(body, '='); eq >= 0 {
		body = body[:eq]
	}
	if body == "" {
		return false
	}
	for _, stem := range opts {
		if strings.HasPrefix(stem, body) {
			return true
		}
	}
	return false
}
