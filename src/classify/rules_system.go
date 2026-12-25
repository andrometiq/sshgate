package classify

import (
	"path"
	"slices"
	"strings"
)

// journalctlDangerousLong is the list of journalctl long options that mutate
// state: rotate, vacuum (delete), flush, sync, release var-log, update the
// catalog, generate FSS keys, or write the cursor to a file.
var journalctlDangerousLong = []string{
	"rotate",
	"vacuum-size",
	"vacuum-time",
	"vacuum-files",
	"flush",
	"sync",
	"relinquish-var",
	"smart-relinquish-var",
	"update-catalog",
	"setup-keys",
	"cursor-file",
}

// journalctlRule: `journalctl` is read iff none of its mutating flags are
// present, shortened or in full (two letters are enough: `--fl` is `--flush`).
// `--cursor` is an option of its own, not a short `--cursor-file`. Cited as
// MAJOR-2 in docs/security-readonly-bypass.md.
func journalctlRule(args []string) Kind {
	for _, a := range args {
		if a == "--cursor" || strings.HasPrefix(a, "--cursor=") {
			continue
		}
		if matchesAbbrev(a, journalctlDangerousLong...) {
			return KindWrite
		}
	}
	return KindRead
}

var dateOptions = options{
	flags:      "Ru",
	values:     "dfr",
	glued:      "I",
	long:       "debug help iso-8601 resolution rfc-2822 rfc-3339 rfc-822 rfc-email uct universal utc version",
	longValues: "date file reference",
}

// dateRule: `date` is read for display (`date`, `date +FMT`, `-u`, `-d STR`,
// `-r FILE`, `-f FILE`) but WRITES the system clock with `-s`/`--set` (also
// bundled, `-us2020-01-01`) or a bare MMDDhhmm-style operand.
func dateRule(args []string) Kind {
	_, operands, ok := dateOptions.parse(args, false)
	for _, a := range operands {
		ok = ok && strings.HasPrefix(a, "+") // +FORMAT
	}
	if !ok {
		return KindWrite
	}
	return KindRead
}

// ipFlags and ipValues are iproute2's harmless options in front of the object.
// They are single-dash words, not bundles. -batch runs a file of commands.
var ipFlags = strings.Fields("-0 -4 -6 -B -M -N -Numeric -V -Version -a -all -br -brief -c -color -d -details " +
	"-h -human -human-readable -iec -j -json -o -oneline -p -pretty -r -resolve -s -stats -statistics " +
	"-t -timestamp -ts -tshort")
var ipValues = strings.Fields("-f -family -l -loops -n -netns -rc -rcvbuf")

// ipRule: iproute2 `ip [OPTIONS] OBJECT [ACTION ...]` is read ONLY for the
// inspection actions (show/list/get/monitor/save + help) or when no action
// is present (object-only, e.g. `ip a`, `ip link`). Any other action
// reconfigures the host and is a WRITE, and so is an option that is not listed.
// The value of an option (`-f inet`) must not be taken for the object, or the
// object would be taken for the action (`ip -f inet l set eth0 down`).
//
// Action classification is prefix-based to honor iproute2's abbreviation
// matching, but a prefix that matches BOTH a read verb and a write verb is
// AMBIGUOUS and falls to WRITE — so `s` (show/save vs set/restore family)
// makes `ip l s eth0 up` a WRITE. Use the unambiguous `sh` for addr-show.
// Cited by the 2026-06-14 adversarial review.
func ipRule(args []string) Kind {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		name, _, _ := strings.Cut(args[0], "=") // -color=never
		if strings.HasPrefix(name, "--") {
			name = name[1:]
		}
		switch {
		case slices.Contains(ipFlags, name):
			args = args[1:]
		case slices.Contains(ipValues, name) && len(args) > 1:
			args = args[2:]
		default:
			return KindWrite
		}
	}
	if len(args) < 2 || ipActionIsRead(args[1]) {
		return KindRead // no action: a status query, e.g. `ip a`, `ip link`
	}
	return KindWrite
}

// ipReadVerbs are the iproute2 actions that only observe state.
var ipReadVerbs = []string{"show", "list", "get", "monitor", "save", "help"}

// ipWriteVerbs are the common iproute2 actions that mutate state. The list is
// only used for AMBIGUITY detection (a token that prefix-matches both a read
// and a write verb is treated as WRITE); any unrecognized action is WRITE
// anyway, so the list does not need to be exhaustive.
var ipWriteVerbs = []string{
	"add", "del", "delete", "set", "change", "chg", "replace", "append",
	"prepend", "flush", "modify", "remove", "restore", "reset", "enslave",
}

// ipActionIsRead reports whether action unambiguously names a read-only
// iproute2 verb: it is a prefix of some read verb and a prefix of NO write
// verb. A prefix that matches both is ambiguous and reported false (WRITE).
func ipActionIsRead(action string) bool {
	matchesRead := false
	for _, v := range ipReadVerbs {
		if strings.HasPrefix(v, action) {
			matchesRead = true
			break
		}
	}
	if !matchesRead {
		return false
	}
	for _, v := range ipWriteVerbs {
		if strings.HasPrefix(v, action) {
			return false // ambiguous read/write prefix => fail safe to WRITE
		}
	}
	return true
}

// ifconfigRule: `ifconfig`, `ifconfig -a` and `ifconfig IFACE` are status
// queries. Anything after the interface configures it: an address, `up`, but
// also `-arp` or `-promisc`, which look like options.
func ifconfigRule(args []string) Kind {
	for len(args) > 0 && slices.Contains([]string{"-a", "-s", "-v"}, args[0]) {
		args = args[1:]
	}
	if len(args) == 0 || (len(args) == 1 && !strings.HasPrefix(args[0], "-")) {
		return KindRead
	}
	return KindWrite
}

// timedatectlRule: `timedatectl` is read for its status/inspection
// subcommands (status/show/show-timesync/timesync-status/list-timezones) and
// the bare no-subcommand form (which prints status). Every other subcommand
// — set-time, set-timezone, set-ntp, set-local-rtc — MUTATES the system clock
// or timezone. Cited by the 2026-06-14 adversarial review.
func timedatectlRule(args []string) Kind {
	_, rest, ok := options{
		flags: "a", values: "Pp", long: "all monitor no-ask-password no-pager value", longValues: "property",
	}.parse(args, false) // -H: see systemctlRule
	if ok && len(rest) == 0 {
		return KindRead
	}
	switch subcommand(rest, ok) {
	case "status", "show", "show-timesync", "timesync-status", "list-timezones":
		return KindRead
	}
	return KindWrite
}

// subcommand returns the first of rest, the words after a program's own
// options, or "" (never a read) if there is none or if an option in front of it
// is unknown. An unknown option may take the next word as its value, and then
// that word is not the subcommand: `git --namespace log clean -fdx`.
func subcommand(rest []string, ok bool) string {
	if !ok || len(rest) == 0 {
		return ""
	}
	return rest[0]
}

var dmesgOptions = options{
	flags:  "HJPSTVWdehkprtuwx",
	values: "FKfls",
	glued:  "L",
	long: "color ctime decode follow follow-new force-prefix help human json kernel noescape nopager notime raw " +
		"reltime show-delta syslog userspace version",
	longValues: "buffer-size facility file kmsg-file level since time-format until",
}

// dmesgRule: `dmesg` is read for printing the kernel ring buffer, but several
// flags clear or change it: --clear/-C (clear), -c/--read-clear (print then
// clear), -D/-E (disable/enable console logging), -n/--console-level (set the
// console log level). Cited by the 2026-06-14 adversarial review.
func dmesgRule(args []string) Kind {
	if _, _, ok := dmesgOptions.parse(args, false); !ok {
		return KindWrite
	}
	return KindRead
}

// hostnameRule: `hostname` with display options only (`-f`, `-i`, `-I`, `-s`,
// `-d`, `-A`, ...) prints a name. An operand is the NEW name and SETS it, and
// `-F FILE` (also glued on) and `-b` set it too. (2026-06-15 rig hunt.)
func hostnameRule(args []string) Kind {
	_, operands, ok := options{
		flags: "AIVadfhisy",
		long:  "alias all-fqdns all-ip-addresses domain fqdn help ip-address long nis short version yp",
	}.parse(args, false)
	if !ok || len(operands) > 0 {
		return KindWrite
	}
	return KindRead
}

// ssRule: `ss` is read for socket inspection, but `-K`/`--kill` forcibly
// closes matching sockets and `-D FILE`/`--diag FILE` writes the raw data to
// FILE. Cited by the 2026-06-14 review.
func ssRule(args []string) Kind {
	for _, a := range args {
		if hasShort(a, "DK", "AFNf") || matchesAbbrev(a, "diag", "kill") {
			return KindWrite
		}
	}
	return KindRead
}

// lastlogRule: `lastlog` is read for reporting last-login times, but
// `-C`/--clear and `-S`/--set WRITE the lastlog database. Cited by the
// 2026-06-14 review.
func lastlogRule(args []string) Kind {
	if _, _, ok := (options{
		flags: "h", values: "btu", long: "help", longValues: "before time user",
	}).parse(args, false); !ok {
		return KindWrite
	}
	return KindRead
}

// lessRule: `less` is read for paging files, but `-o`/`-O`/`--log-file` write a
// copy of the input to a file, and a lesskey file or text (`-k`, `--lesskey-*`)
// can set LESSOPEN, which less runs. less ends the value of an option at a `$`
// and reads options on from there, so no letter of a bundle is safely a value.
// `+CMD` and --cmd run a less command; only going to a place in the file is a
// read, and a line break would start the next command. (less takes --LOG-FILE in
// any case. Cited by the 2026-06-14 adversarial review.)
func lessRule(args []string) Kind {
	for _, a := range args {
		if hasLineBreak(a) {
			return KindWrite
		}
		if hasShort(a, "Oko$ ", "") || matchesAbbrev(strings.ToLower(a), "cmd", "log-file",
			"lesskey-content", "lesskey-file", "lesskey-src") {
			return KindWrite
		}
		if strings.HasPrefix(a, "--") && strings.Contains(a, "$") {
			return KindWrite
		}
		if cmd := strings.TrimLeft(a, "+"); cmd != a &&
			strings.Trim(cmd, "0123456789FGg%") != "" && !strings.HasPrefix(cmd, "/") {
			return KindWrite
		}
	}
	return KindRead
}

var systemctlOptions = options{
	flags:  "alqr",
	values: "Pnopt",
	long: "after all before failed full legend no-ask-password no-legend no-pager plain quiet recursive reverse show-types " +
		"system user value wait with-dependencies",
	longValues: "lines output property root state timestamp type",
}

// systemctlRule: only inspection subcommands are read. Anything that can
// change unit state is write. The options are checked behind the subcommand too:
// before systemd 235 the host of -H could be an option of ssh.
func systemctlRule(args []string) Kind {
	_, rest, ok := systemctlOptions.parse(args, false)
	switch subcommand(rest, ok) {
	case "status", "is-active", "is-enabled", "is-failed",
		"list-units", "list-unit-files", "list-sockets", "list-timers",
		"show", "cat", "get-default",
		// NEW readers. set-environment / unset-environment / import-environment
		// are NOT added → they stay WRITE.
		"show-environment", "list-dependencies", "list-jobs", "is-system-running":
		return KindRead
	}
	return KindWrite
}

var kubectlOptions = options{
	values:     "nv",
	long:       "insecure-skip-tls-verify warnings-as-errors",
	longValues: "cluster context kubeconfig namespace request-timeout user v",
}

// kubectlRule: only inspection subcommands read; anything that can mutate
// cluster state writes. FAIL-CLOSED: any unrecognized subcommand → WRITE.
// Two verbs need second-token guards: `cluster-info dump` writes files, and
// `config` has write subcommands. `-o go-template`/`jsonpath`/`--format` are
// Go text/template (sandboxed, no shell exec) — not a hole.
func kubectlRule(args []string) Kind {
	if !kubectlOptionsRead(args) {
		return KindWrite
	}
	_, rest, ok := kubectlOptions.parse(args, true)
	switch subcommand(rest, ok) {
	case "get", "describe", "logs", "events", "top", "explain",
		"api-resources", "api-versions", "version":
		return KindRead
	case "cluster-info":
		// bare `cluster-info` prints endpoints (READ); `cluster-info dump`
		// writes files (WRITE).
		if _, rest, ok = kubectlOptions.parse(rest[1:], true); ok && len(rest) == 0 {
			return KindRead
		}
	case "config":
		_, rest, ok = kubectlOptions.parse(rest[1:], true)
		switch subcommand(rest, ok) {
		case "view", "current-context", "get-contexts", "get-clusters", "get-users":
			return KindRead
		}
		// set / set-context / use-context / set-credentials / ... write
	}
	// apply/delete/edit/scale/rollout/exec/cp/patch/create/replace/label/
	// annotate/drain/cordon/uncordon/taint/run/port-forward/proxy/attach/set/...
	return KindWrite
}

// kubectlOptionsRead checks the global options that work after every
// subcommand. Some write a file (a profile, a log, the cache), and a kubeconfig
// names a program to run for the login: fed through a pipe (/dev/stdin) it is
// the caller's own text.
func kubectlOptionsRead(args []string) bool {
	for i, a := range args {
		if !strings.HasPrefix(a, "--") {
			continue
		}
		name, val, eq := strings.Cut(a[2:], "=")
		switch strings.ReplaceAll(name, "_", "-") {
		case "cache-dir", "kuberc", "log-dir", "log-file", "profile", "profile-output":
			return false
		case "kubeconfig":
			if !eq && i+1 < len(args) {
				val = args[i+1]
			}
			if isFedPath(val) {
				return false
			}
		}
	}
	return true
}

// fromRoot returns name as a path from the root, without the first slash. The home
// or current folder in front of it counts as the root, which it is for some service
// accounts. ok is false if another variable makes the first folder unknown.
func fromRoot(name string) (clean string, ok bool) {
	for _, home := range []string{"~/", string(varMark) + "HOME/", string(varMark) + "PWD/"} {
		if rest, cut := strings.CutPrefix(name, home); cut {
			name = rest
			break
		}
	}
	clean = strings.TrimPrefix(path.Clean("/"+name), "/")
	first, _, _ := strings.Cut(clean, "/")
	return clean, strings.IndexByte(first, varMark) < 0
}

// isFedPath reports whether a file name can stand for text that the caller feeds
// in (stdin, a pipe) instead of a file that is on the server. A pattern can match
// one of those (/de?/stdin).
func isFedPath(name string) bool {
	clean, ok := fromRoot(name)
	return !ok || clean == "-" || strings.HasPrefix(clean, "dev/") || strings.HasPrefix(clean, "proc/") ||
		strings.Contains(name, "..") || strings.IndexByte(name, globMark) >= 0
}

// serviceRule: `service NAME status` is read; everything else is write. The
// word after the name is the action (`service nginx stop status` stops), and a
// name with a slash is the path of a program to run.
func serviceRule(args []string) Kind {
	if len(args) == 2 && args[1] == "status" &&
		!strings.HasPrefix(args[0], "-") && strings.IndexByte(args[0], '/') < 0 {
		return KindRead
	}
	return KindWrite
}

var dockerOptions = options{
	flags: "D", values: "cl", long: "debug", longValues: "context log-level",
}

var composeOptions = options{
	values:     "fp",
	long:       "all-resources compatibility",
	longValues: "ansi env-file file parallel profile progress project-directory project-name",
}

// dockerRule: introspection subcommands are read; lifecycle ones are write.
// Keeps the top-level read verbs and adds two-level parsing for the namespaced
// management commands. FAIL-CLOSED: any (namespace, verb) pair not explicitly
// listed READ → WRITE, so a write verb one token deeper (`network rm`,
// `system prune`, `compose up`) is denied.
func dockerRule(args []string) Kind {
	_, rest, ok := dockerOptions.parse(args, true)
	sub := subcommand(rest, ok)
	switch sub {
	case "ps", "logs", "inspect", "images", "stats",
		"version", "info", "top", "diff", "history",
		"port", "events", "search":
		return KindRead
	case "system", "network", "volume", "image", "container",
		"node", "service", "compose", "context":
		verbs, own := rest[1:], options{}
		if sub == "compose" {
			own = composeOptions
		}
		found, verbs, ok := own.parse(verbs, true)
		for _, o := range found {
			// Compose clones a file that is a URL (with a colon) or begins with the
			// name of a host (github.com/a/b).
			// An env file can name the compose file.
			if o.name == "f" || o.name == "file" || o.name == "env-file" {
				file := strings.TrimPrefix(o.value, "=") // -f=FILE
				dir, _, sub := strings.Cut(file, "/")
				ok = ok && !strings.ContainsAny(file, ":#") && !isFedPath(file) && (!sub || dir == "." || !strings.Contains(dir, "."))
			}
		}
		verb := subcommand(verbs, ok)
		// `compose config` renders the merged config to stdout (READ) but
		// `-o`/`--output FILE` writes a file (M1) — route it through the
		// flag-check BEFORE the namespaced-read table.
		if sub == "compose" && verb == "config" {
			return dockerComposeConfigKind(verbs[1:])
		}
		if dockerNamespacedRead(sub, verb) {
			return KindRead
		}
		return KindWrite
	}
	return KindWrite
}

// dockerComposeConfigKind: `docker compose config` renders the merged config
// to stdout (READ) UNLESS -o/--output names a file (WRITE). GNU-style:
// -o FILE, -o<file>, -qo FILE, --output FILE, --output=FILE all write.
func dockerComposeConfigKind(args []string) Kind {
	for _, a := range args {
		if hasShort(a, "o", "") || matchesAbbrev(a, "output") {
			return KindWrite
		}
	}
	return KindRead
}

// dockerNamespacedRead reports whether `docker <ns> <verb>` only reads.
func dockerNamespacedRead(ns, verb string) bool {
	switch ns {
	case "system":
		return verb == "df" || verb == "info" || verb == "events"
	case "network":
		return verb == "ls" || verb == "inspect"
	case "volume":
		return verb == "ls" || verb == "inspect"
	case "image":
		return verb == "ls" || verb == "inspect" || verb == "history"
	case "container":
		return verb == "ls" || verb == "inspect" || verb == "logs" ||
			verb == "stats" || verb == "top" || verb == "diff" || verb == "port"
	case "node":
		return verb == "ls" || verb == "inspect"
	case "service":
		return verb == "ls" || verb == "ps" || verb == "inspect" || verb == "logs"
	case "compose":
		// `config` is handled by dockerComposeConfigKind before this table is
		// consulted (removed here to avoid confusion; leaving it in would be
		// dead but harmless).
		return verb == "ps" || verb == "logs" ||
			verb == "ls" || verb == "top" || verb == "images" || verb == "version"
	case "context":
		return verb == "ls" || verb == "inspect" || verb == "show"
	}
	return false
}

// gitOptions are git's own options, in front of the subcommand. `-c KEY=VAL`
// and --config-env inject config, and many config keys run a command
// (core.pager, core.sshCommand, diff.external, any alias.*); --exec-path names
// the folder git's programs come from. Cited as MAJOR-3 in
// docs/security-readonly-bypass.md.
var gitOptions = options{
	flags:      "P",
	values:     "C",
	long:       "bare literal-pathspecs no-optional-locks no-pager no-replace-objects",
	longValues: "git-dir work-tree",
}

// gitRule: read-only porcelain only. Anything that updates refs, the
// index, or the working tree is write.
func gitRule(args []string) Kind {
	_, rest, ok := gitOptions.parse(args, true)
	sub := subcommand(rest, ok)
	if sub == "" {
		return KindWrite
	}
	args = rest[1:]
	for _, a := range args {
		// SEC-2 (2026-07-10): every command that takes the diff or log options
		// (diff, show, log, and also shortlog, reflog, blame, stash list) writes
		// to --output=FILE. Leave `-O<file>` alone: git-diff's --orderfile.
		if matchesAbbrev(a, "output") {
			return KindWrite
		}
	}
	switch sub {
	case "status", "log", "diff", "show",
		"blame", "describe",
		"rev-parse", "ls-files", "shortlog",
		// cat-file --textconv (and pre-existing `git log --ext-diff`) can exec
		// a REPO-CONFIGURED filter/differ. That requires a pre-existing
		// malicious repo config on the host (inline `-c` is guarded above; env
		// vectors are denied by harmlessEnv), so it is repo-trust, not
		// inline command injection — an accepted residual, out of scope for W2
		// (Mi4). NOTE that `grep` is deliberately NOT in this plain-reader list.
		"cat-file", "show-ref", "for-each-ref", "count-objects":
		return KindRead
	case "ls-remote":
		return gitLsRemoteKind(args)
	case "grep":
		return gitGrepKind(args) // C2 — pager/-O exec guard
	case "tag":
		return gitTagKind(args)
	case "worktree": // add/remove/move/prune/lock/unlock/repair write
		return readIf(len(args) > 0 && args[0] == "list")
	case "reflog":
		// git takes only the first word for a subcommand (expire, delete); an
		// option there means `reflog show`.
		return readIf(len(args) == 0 || args[0] == "show" || strings.HasPrefix(args[0], "-"))
	case "branch":
		return gitBranchKind(args)
	case "remote":
		return gitRemoteKind(args)
	case "stash":
		// Bare `git stash` is `git stash push`, and so is every form with an
		// option first: in `git stash -m list` the word list is the message.
		return readIf(len(args) > 0 && (args[0] == "list" || args[0] == "show"))
	case "config":
		return gitConfigKind(args)
	}
	return KindWrite
}

// gitAddressRuns reports whether git may run a command out of the address of a
// remote: `ext::COMMAND` (git before 2.12 allows it by default) and a host that
// ssh takes for an option (`ssh://-oProxyCommand=...`, git before 2.14).
func gitAddressRuns(words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool {
		return strings.Contains(w, "::") || strings.Contains(w, "://-") || strings.HasPrefix(w, "-")
	})
}

// gitLsRemoteKind: `git ls-remote` lists the refs of a remote, but
// --upload-pack/--exec name the program to run for it.
func gitLsRemoteKind(args []string) Kind {
	_, operands, ok := options{
		flags:      "hqt",
		long:       "branches exit-code get-url heads quiet refs symref tags",
		longValues: "sort",
	}.parse(args, false)
	return readIf(ok && !gitAddressRuns(operands))
}

// gitGrepKind: `git grep <pattern>` reads, but -O / --open-files-in-pager
// opens the matching files in a pager/command, executing arbitrary shell
// (`git grep -O'touch x'`, `--open='touch x;'`). Even bare -O
// runs $GIT_PAGER/$PAGER/core.pager. Route ANY such form to WRITE; plain git
// grep stays READ.
func gitGrepKind(args []string) Kind {
	for _, a := range args {
		if hasShort(a, "O", "ABCefm") || matchesAbbrev(a, "open-files-in-pager") {
			return KindWrite
		}
	}
	return KindRead
}

// gitListing are the options that make `git tag` and `git branch` list, so that
// an operand is a pattern. --sort, --format, --column and the like do not: with
// them an operand is still the name of a new tag or branch.
var gitListing = []string{"list", "contains", "no-contains", "merged", "no-merged", "points-at"}

// gitTagKind: listing forms READ; create/delete/force WRITE.
func gitTagKind(args []string) Kind {
	found, names, ok := options{
		flags: "il",
		glued: "n",
		long: "color column contains ignore-case list merged no-color no-column no-contains no-merged " +
			"omit-empty",
		longValues: "format points-at sort",
	}.parse(args, false)
	for _, o := range found {
		// For git -n-1 is no -n at all, and so may be a number too large for it.
		if o.name == "n" && o.value != "" && (!isAllDigits(o.value) || len(o.value) > 6) {
			return KindWrite
		}
	}
	return readIf(ok && (len(names) == 0 || has(found, "l", "n") || has(found, gitListing...)))
}

// gitBranchKind classifies `git branch ...`, failing closed: READ is the
// listing/inspection surface only. An operand without an option that lists
// creates a branch (`git branch newfeature` was a confirmed Tier-1 read-only
// bypass, 2026-07-09), and every option that is not listed here (-d, -m, -c,
// -f, -u, --edit-description, --no-list, ...) changes a ref or the config.
func gitBranchKind(args []string) Kind {
	found, names, ok := options{
		flags: "ailqrv",
		long: "abbrev all color column contains ignore-case list merged no-abbrev no-color no-column no-contains " +
			"no-merged omit-empty quiet remotes show-current verbose",
		longValues: "format points-at sort",
	}.parse(args, false)
	if !ok {
		return KindWrite
	}
	if len(names) == 0 || has(found, gitListing...) {
		return KindRead
	}
	// Before git 2.19 `-l NAME` creates NAME with a reflog. The name of a branch
	// cannot hold a pattern character.
	return readIf(has(found, "l") && !slices.ContainsFunc(names, func(n string) bool {
		return !strings.ContainsAny(n, "*?[") || strings.IndexByte(n, globMark) >= 0
	}))
}

// gitRemoteKind classifies `git remote …` by OPERATION FORM, failing closed.
// The listing/inspection forms READ: bare `git remote` and `git remote -v`
// (list configured remotes), `git remote show <name>` (query), and
// `git remote get-url <name>` (query). Every other subcommand mutates
// `.git/config` and is a WRITE: add / remove / rm / rename / set-url /
// set-head / set-branches / prune / update.
func gitRemoteKind(args []string) Kind {
	_, rest, ok := options{flags: "v", long: "verbose"}.parse(args, true)
	switch {
	case !ok:
		return KindWrite
	case len(rest) == 0:
		return KindRead
	case rest[0] == "show": // the name may be an address
		_, names, ok := options{flags: "n"}.parse(rest[1:], false)
		return readIf(ok && !gitAddressRuns(names))
	}
	return readIf(rest[0] == "get-url")
}

var gitConfigOptions = options{
	flags:  "lz",
	values: "f",
	long: "all bool bool-or-int bool-or-str expiry-date fixed-value get get-all get-color get-colorbool get-regexp " +
		"get-urlmatch global includes int list local name-only no-includes no-type null path show-origin show-scope " +
		"system worktree",
	longValues: "blob default file type",
}

// gitConfigKind classifies `git config …` by OPERATION FORM, failing closed.
//
// git stops reading options at the first operand, so only an option in front of
// it counts: `git config --global alias.x '!cmd' --get` SETS the alias.
//
// READ is granted to an explicit query form in front (--get / --get-all /
// --get-regexp / --get-urlmatch / --get-color / --get-colorbool, --list / -l),
// to a bare `git config` (prints usage), to `git config list` and to
// `git config KEY`, which prints the value (C3, 2026-07-10).
//
// EVERYTHING ELSE is WRITE: an option that is not listed (--add, --unset,
// --replace-all, --edit / -e, ... and every shortened name), `KEY VALUE` (a
// confirmed Tier-1 read-only bypass, 2026-07-09: `git config --global alias.x
// '!touch /tmp/pwned'`), and the subcommand verbs of git 2.46+ (`git config
// edit` opens the editor). `git config get KEY` is WRITE too: older git reads
// it as `KEY VALUE`.
func gitConfigKind(args []string) Kind {
	found, operands, ok := gitConfigOptions.parse(args, true)
	if !ok {
		return KindWrite
	}
	if len(operands) == 0 || operands[0] == "list" || has(found, "l", "list", "get", "get-all", "get-regexp",
		"get-urlmatch", "get-color", "get-colorbool") {
		return KindRead
	}
	switch operands[0] {
	case "set", "unset", "unset-all", "add", "replace-all",
		"remove-section", "rename-section", "edit":
		return KindWrite
	}
	return readIf(len(operands) == 1 && strings.IndexByte(operands[0], globMark) < 0)
}
