package classify

import (
	"slices"
	"strings"
)

// This file holds the W2-3a "probe" arg-rules: read utilities that have a
// write form gated behind a specific flag/positional, plus the razor-narrow
// interpreter version-probe rule. Every rule fails closed — any form not
// explicitly recognized as a read is WRITE.

// treeRule: `tree` prints a directory listing (READ) but `-o FILE` /
// `--output FILE` writes the listing to a file, and `-R` writes a 00Tree.html
// into subfolders. In tree a value is always the next word (`-Lo 1 FILE`), so
// every letter of a bundle is an option.
func treeRule(args []string) Kind {
	for _, a := range args {
		if hasShort(a, "oR", "") || matchesAbbrev(a, "output") {
			return KindWrite
		}
	}
	return KindRead
}

// crontabRule: READ only for the list form (`crontab -l`, with `-u USER`).
// `crontab -e` (edit), `-r` (remove), a bare FILE (install), and bare `crontab`
// (reads stdin and REPLACES the crontab) are all WRITE.
func crontabRule(args []string) Kind {
	found, files, ok := options{flags: "l", values: "u", long: "list", longValues: "user"}.parse(args, false)
	if ok && len(files) == 0 && has(found, "l", "list") {
		return KindRead
	}
	return KindWrite
}

var sysctlOptions = options{
	flags:      "AVXabdehNnq",
	values:     "r",
	long:       "all binary deprecated help ignore names quiet values version",
	longValues: "pattern",
}

// sysctlRule: READ for queries (`sysctl -a`, `sysctl -n key`, `sysctl key`).
// WRITE for a `key=value` operand and for every option that sets values: `-w`,
// `-p`/`--load`, `-f`, `--system`/`-S` (SEC-3, 2026-07-10), alone or bundled.
func sysctlRule(args []string) Kind {
	_, keys, ok := sysctlOptions.parse(args, false)
	if !ok || strings.Contains(strings.Join(keys, " "), "=") {
		return KindWrite
	}
	return KindRead
}

// mountRule: bare `mount` and the listing options (`-l`, `-v`, `-t TYPE`) list
// mounts = READ. Any operand (a device, a target, an fstab entry) and any other
// option (`-a`, `-o`, `--source`, `--target`, ...) can mount = WRITE.
func mountRule(args []string) Kind {
	_, operands, ok := options{
		flags: "Vhlv", values: "t", long: "help show-labels verbose version", longValues: "types",
	}.parse(args, false)
	if !ok || len(operands) > 0 {
		return KindWrite
	}
	return KindRead
}

// getentRule: `getent` prints entries of the system databases, but the value of
// `-s` names a library to load (libnss_VALUE.so.2); with a slash in it that can
// be any file.
func getentRule(args []string) Kind {
	found, _, ok := options{
		flags: "AVi", values: "s", long: "help no-addrconfig no-idn usage version", longValues: "service",
	}.parse(args, false)
	for _, o := range found {
		ok = ok && strings.IndexByte(o.value, '/') < 0
	}
	if !ok {
		return KindWrite
	}
	return KindRead
}

// locateRule: the old slocate builds a database with -u/-U and writes one with
// -o; other locates have no such option.
func locateRule(args []string) Kind {
	for _, a := range args {
		if hasShort(a, "Uou", "deflnr") || matchesAbbrev(a, "output", "update") {
			return KindWrite
		}
	}
	return KindRead
}

// zutilsRule: in the zutils package zcat, zgrep and zdiff take the program that
// unpacks a format as an option (--gz=CMD) and run it.
func zutilsRule(args []string) Kind {
	for _, a := range args {
		if matchesAbbrev(a, "bz2", "gz", "lz", "xz", "zst") {
			return KindWrite
		}
	}
	return KindRead
}

// testRule: `test` and `[` only evaluate, but `-v NAME` and `-R NAME` make bash
// evaluate a subscript in NAME, and with it a command substitution.
func testRule(args []string) Kind {
	if slices.Contains(args, "-v") || slices.Contains(args, "-R") {
		return KindWrite
	}
	return KindRead
}

// printfRule: `printf` prints, but bash sets a shell variable with `-v NAME`
// and with `%n` in the format. Setting PATH chooses the program of the next
// command, and a subscript in NAME is evaluated.
func printfRule(args []string) Kind {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	} else if len(args) > 0 && strings.HasPrefix(args[0], "-") {
		return KindWrite
	}
	if len(args) == 0 {
		return KindRead
	}
	for f := args[0]; ; {
		i := strings.IndexByte(f, '%')
		if i < 0 {
			return KindRead
		}
		f = strings.TrimLeft(f[i+1:], "-+ #0'*.123456789hjlLqtzZ$")
		if f != "" && (f[0] == 'n' || f[0] == varMark || f[0] == globMark) { // "%1$#n" is %10n
			return KindWrite
		}
		f = strings.TrimPrefix(f, "%")
	}
}

// commandRule: the `command` builtin. READ only for the describe probes
// `command -v NAME` / `command -V NAME`, where `-v`/`-V` is command's OWN
// option in the LEADING flag run. Any WRAPPED command name (the first non-flag
// token) means `command` RUNS it → WRITE (fail-closed; do NOT recurse —
// `command` bypasses functions/aliases and `-p` still executes).
//
// SEC-1 (2026-07-10): the old rule scanned ALL args for `-v`/`-V`, so
// `command rm -v -rf /srv/data`, `command sh -v -c '…'`, `command umount -v
// /mnt` classified READ — a `-v`/`-V` buried in the WRAPPED command's args was
// mistaken for command's describe flag, executing arbitrary UNSIGNED commands
// on a Tier-1 host. Fix: stop scanning at the first non-flag token; a `-v`/`-V`
// is READ only when it appears BEFORE any wrapped command name.
func commandRule(args []string) Kind {
	for _, a := range args {
		if a == "-v" || a == "-V" {
			return KindRead // command's own describe flag (leading flag run)
		}
		if len(a) == 0 || a[0] != '-' {
			return KindWrite // first non-flag token = wrapped command → runs it
		}
		// Some other leading flag (e.g. `-p`, which still EXECUTES with the
		// default PATH): keep scanning the leading flag run for -v/-V.
	}
	return KindWrite // no describe flag and no wrapped command → fail closed
}

// fileRule: `file PATH` identifies a file's type (READ), but `file -C` /
// `--compile` COMPILES a magic database to a `<name>.mgc` file on disk (a
// write). C1 (2026-07-10): `"file": nil` was an always-READ allowlist head, so
// `file -C` / `file -C -m X` ran UNSIGNED on a Tier-1 host and created/clobbered
// a `.mgc` file.
func fileRule(args []string) Kind {
	for _, a := range args {
		if hasShort(a, "C", "FPefm") || matchesAbbrev(a, "compile") {
			return KindWrite
		}
	}
	return KindRead
}

// ulimitRule: READ for query forms (`ulimit -a`, `ulimit -n`); a value, in its
// own word or glued on (`-n64`), sets the limit = WRITE.
func ulimitRule(args []string) Kind {
	for _, a := range args {
		if len(a) < 2 || a[0] != '-' || strings.Trim(a[1:len(a)-1], "HS") != "" || !isAwkIdentChar(a[len(a)-1]) {
			return KindWrite
		}
	}
	return KindRead
}

// historyRule: bare `history` or `history N` prints (READ). Any flag (`-c`
// clear, `-w FILE` write, `-d`, `-a`, `-r`, `-n`) is WRITE.
func historyRule(args []string) Kind {
	for _, a := range args {
		if len(a) > 0 && a[0] == '-' {
			return KindWrite
		}
	}
	return KindRead
}

var watchOptions = options{
	flags:      "bcegptx",
	values:     "n",
	glued:      "d", // `-dn 1 CMD` is -d with the value "n"; it runs the command `1`
	long:       "beep chgexit color differences errexit exec no-title precise",
	longValues: "interval",
}

// watchRule: `watch` joins its words with spaces and hands the line to `sh -c`,
// so a quoted operator is live again (`watch ls ';' rm x`). Classify that line.
// Only with -x/--exec it starts the words as they are. A file name out of a
// pattern would land in that line too, so a pattern is a write.
// Wired in init() (recursive), like env.
func watchRule(args []string) Kind {
	found, wrapped, ok := watchOptions.parse(args, true)
	if !ok || len(wrapped) == 0 {
		return KindWrite
	}
	line := strings.Join(wrapped, " ")
	if strings.IndexByte(line, globMark) >= 0 {
		return KindWrite
	}
	if has(found, "x", "exec") {
		return classifyWrapped(wrapped)
	}
	return Classify(strings.ReplaceAll(line, string(varMark), "$"))
}

// interpreterVersionRule returns an argRule that classifies READ ONLY when
// args is exactly one allowed version flag; everything else (bare REPL, -c,
// -e, a script path, extra args) stays WRITE. Interpreters exec arbitrary
// code, so this is intentionally the narrowest possible carve-out — never a
// blanket allowlist. Per-head allowed sets differ deliberately (e.g.
// `python -v` is verbose-REPL, not a version print; `ruby -v` enters program
// mode and reads stdin — both excluded).
func interpreterVersionRule(allowed ...string) argRule {
	set := make(map[string]bool, len(allowed))
	for _, f := range allowed {
		set[f] = true
	}
	return func(args []string) Kind {
		if len(args) == 1 && set[args[0]] {
			return KindRead
		}
		return KindWrite
	}
}
