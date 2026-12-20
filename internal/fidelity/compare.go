package fidelity

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// ChannelResult captures stdout, stderr, and exit status independently.
type ChannelResult struct {
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// CompareOptions carries per-row comparison parameters and dynamic witnesses.
type CompareOptions struct {
	RowID        string
	Comparator   string
	ExpectedDiff string
	ExpectedExit string
	// WitnessTokens are required concrete substrings (PIDs, nonces, fixture
	// names, socket endpoints) that must appear in the control (and in jailed
	// output unless the declared expected_diff explicitly accounts for their
	// absence, such as PIDOF-EXE-DENIED or NET-DENIED-NO-PIN).
	WitnessTokens []string
	// StablePSPIDs lists PIDs (e.g. "1", test PID, sleeper PID) required for ps_stable.
	StablePSPIDs []string
	// ProjectControl transforms only the unjailed control output for userns
	// single-ID mapping (never mutating jailed output so bad mappings fail).
	ProjectControl func(string) string
	// ExtraDiffCheck runs row-specific verification for a declared ExpectedDiff
	// (e.g. independent /proc/<pid>/exe readlink denial or unchanged SQLite DB).
	ExtraDiffCheck func(control, jailed ChannelResult) error
}

var validComparators = map[string]bool{
	"exact": true, "nonzero_diff": true,
	"ps_stable": true, "top_pid": true, "pgrep_pid": true,
	"ss_procfs": true, "df_devshm": true, "ip_lifetimes": true, "ls_entries": true,
	"lsof_socket": true, "netstat_socket": true,
	"systemctl_status": true, "systemctl_units": true, "systemctl_show": true,
	"docker_ps": true, "docker_inspect": true, "docker_images": true,
	"docker_stats": true, "docker_logs": true, "docker_top": true, "docker_version": true,
	"timedatectl": true, "journal_bounded": true, "env_subset": true,
	"uptime_shape": true, "free_shape": true, "date_shape": true,
	"last_w_who": true, "du_shape": true, "dmesg_bounded": true,
	"locate_entries": true, "ordinary_daemon_deny": true,
	"net_deny": true, "net_allow": true, "net_allow_rtt": true, "follow_nonce": true,
	"pidof_exe_denied": true, "sqlite_write_denied": true,
}

func ValidComparator(name string) bool { return validComparators[name] }

var ipLifetimesRE = regexp.MustCompile(`valid_lft \S+ preferred_lft \S+`)
var procMemNumRE = regexp.MustCompile(`\d+`)
var bind9UnixProbeWarnRE = regexp.MustCompile(`^(.*/)?net\.c:[0-9]+:try_proto\(\): socket\(\): Operation not permitted \(1\)$`)

// Compare validates control & jailed ChannelResults separately on exit, stdout,
// and stderr, enforcing witnesses and narrow expected-difference categories.
func Compare(control, jailed ChannelResult, opts CompareOptions) error {
	if !ValidComparator(opts.Comparator) {
		return fmt.Errorf("%s: unknown comparator %q", opts.RowID, opts.Comparator)
	}
	ctrl := control
	if opts.ProjectControl != nil {
		ctrl.Stdout = opts.ProjectControl(ctrl.Stdout)
	}

	// Verify control witnesses up front (control must be meaningful, never vacuously empty).
	for _, tok := range opts.WitnessTokens {
		if tok == "" {
			return fmt.Errorf("%s: empty witness token declared", opts.RowID)
		}
		if !strings.Contains(ctrl.Stdout, tok) && !strings.Contains(ctrl.Stderr, tok) {
			return fmt.Errorf("%s: control output missing required witness %q (exit=%d stdout=%q stderr=%q)", opts.RowID, tok, ctrl.Exit, truncate(ctrl.Stdout, 240), truncate(ctrl.Stderr, 240))
		}
	}

	// Expected-difference comparators must confirm the declared difference
	// ACTUALLY happened (failing if it disappeared) and no unrelated damage occurred.
	switch opts.ExpectedDiff {
	case "PIDOF-EXE-DENIED":
		if ctrl.Exit != 0 || strings.TrimSpace(ctrl.Stdout) == "" {
			return fmt.Errorf("%s: PIDOF-EXE-DENIED control invalid: %+v", opts.RowID, ctrl)
		}
		if jailed.Exit == 0 && strings.TrimSpace(jailed.Stdout) == strings.TrimSpace(ctrl.Stdout) {
			return fmt.Errorf("%s: declared expected difference PIDOF-EXE-DENIED disappeared", opts.RowID)
		}
		if jailed.Exit != 1 || jailed.Stdout != "" || jailed.Stderr != "" {
			return fmt.Errorf("%s: PIDOF-EXE-DENIED unrelated damage: got exit=%d stdout=%q stderr=%q", opts.RowID, jailed.Exit, jailed.Stdout, jailed.Stderr)
		}
		if opts.ExtraDiffCheck != nil {
			if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
				return fmt.Errorf("%s: %w", opts.RowID, err)
			}
		}
		return nil

	case "SQLITE-READONLY-WRITE":
		if ctrl.Exit != 0 {
			return fmt.Errorf("%s: SQLITE-READONLY-WRITE control must succeed unjailed, got exit=%d stderr=%q", opts.RowID, ctrl.Exit, ctrl.Stderr)
		}
		if jailed.Exit == 0 {
			return fmt.Errorf("%s: declared expected difference SQLITE-READONLY-WRITE disappeared (write succeeded jailed)", opts.RowID)
		}
		lowErr := strings.ToLower(jailed.Stderr)
		if !strings.Contains(lowErr, "readonly") && !strings.Contains(lowErr, "read-only") && !strings.Contains(lowErr, "permission denied") && !strings.Contains(lowErr, "unable to open") {
			return fmt.Errorf("%s: SQLITE-READONLY-WRITE unexpected stderr %q", opts.RowID, jailed.Stderr)
		}
		if opts.ExtraDiffCheck != nil {
			if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
				return fmt.Errorf("%s: %w", opts.RowID, err)
			}
		}
		return nil

	case "NET-DENIED-NO-PIN":
		if ctrl.Exit != 0 {
			return fmt.Errorf("%s: NET-DENIED-NO-PIN control must succeed unjailed, got exit=%d stderr=%q", opts.RowID, ctrl.Exit, ctrl.Stderr)
		}
		if jailed.Exit == 0 {
			return fmt.Errorf("%s: declared expected difference NET-DENIED-NO-PIN disappeared (jailed command exited 0: stdout=%q stderr=%q)", opts.RowID, truncate(jailed.Stdout, 160), truncate(jailed.Stderr, 160))
		}
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: NET-DENIED-NO-PIN received gate refusal (exit=%d stderr=%q) instead of confined client network denial", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		// Ensure jailed output did NOT receive the control's network payload witness.
		for _, tok := range opts.WitnessTokens {
			if strings.Contains(jailed.Stdout, tok) {
				return fmt.Errorf("%s: NET-DENIED-NO-PIN leaked network witness %q into jailed stdout", opts.RowID, tok)
			}
		}
		if strings.TrimSpace(jailed.Stderr) == "" && strings.TrimSpace(jailed.Stdout) == "" {
			return fmt.Errorf("%s: NET-DENIED-NO-PIN produced silent failure with empty stderr/stdout", opts.RowID)
		}
		if opts.ExtraDiffCheck != nil {
			if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
				return fmt.Errorf("%s: %w", opts.RowID, err)
			}
		}
		return nil

	case "ORDINARY-DAEMON-SOCKET-DENIED":
		if jailed.Exit == 0 && jailed.Stdout == ctrl.Stdout && jailed.Stderr == ctrl.Stderr {
			return fmt.Errorf("%s: declared expected difference ORDINARY-DAEMON-SOCKET-DENIED disappeared", opts.RowID)
		}
		if jailed.Exit == 0 {
			return fmt.Errorf("%s: ORDINARY-DAEMON-SOCKET-DENIED expected non-zero jailed exit, got 0 (stdout=%q)", opts.RowID, jailed.Stdout)
		}
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: ORDINARY-DAEMON-SOCKET-DENIED received gate refusal (exit=%d stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		if strings.TrimSpace(jailed.Stderr) == "" {
			return fmt.Errorf("%s: ORDINARY-DAEMON-SOCKET-DENIED missing denial diagnostic on stderr", opts.RowID)
		}
		return nil

	case "DEV-SHM":
		if jailed.Exit != ctrl.Exit {
			return fmt.Errorf("%s: DEV-SHM exit mismatch: control=%d jailed=%d", opts.RowID, ctrl.Exit, jailed.Exit)
		}
		if jailed.Stderr != ctrl.Stderr {
			return fmt.Errorf("%s: DEV-SHM stderr mismatch: control=%q jailed=%q", opts.RowID, ctrl.Stderr, jailed.Stderr)
		}
		cNorm, jNorm := normalizeDF(ctrl.Stdout), normalizeDF(jailed.Stdout)
		if cNorm == jNorm {
			return fmt.Errorf("%s: declared expected difference DEV-SHM disappeared (df output identical)", opts.RowID)
		}
		if !strings.Contains(jailed.Stdout, "/dev/shm") && !strings.Contains(jailed.Stdout, "Filesystem") {
			return fmt.Errorf("%s: DEV-SHM corrupted df output: %q", opts.RowID, truncate(jailed.Stdout, 240))
		}
		for _, tok := range opts.WitnessTokens {
			if !strings.Contains(jailed.Stdout, tok) {
				return fmt.Errorf("%s: DEV-SHM jailed stdout missing required witness %q", opts.RowID, tok)
			}
		}
		return nil

	case "SS-PROCFS-V6ONLY":
		if jailed.Exit != ctrl.Exit {
			return fmt.Errorf("%s: SS-PROCFS-V6ONLY exit mismatch: control=%d jailed=%d", opts.RowID, ctrl.Exit, jailed.Exit)
		}
		if ctrl.Stdout == jailed.Stdout && ctrl.Stderr == jailed.Stderr {
			return fmt.Errorf("%s: declared expected difference SS-PROCFS-V6ONLY disappeared", opts.RowID)
		}
		if jailed.Stderr != "" {
			for _, line := range strings.Split(strings.TrimSuffix(jailed.Stderr, "\n"), "\n") {
				if line != "Cannot open netlink socket: Operation not permitted" {
					return fmt.Errorf("%s: SS-PROCFS-V6ONLY unexpected stderr line %q", opts.RowID, line)
				}
			}
		}
		if opts.ExtraDiffCheck != nil {
			if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
				return fmt.Errorf("%s: %w", opts.RowID, err)
			}
		}
		for _, tok := range opts.WitnessTokens {
			if !strings.Contains(jailed.Stdout, tok) {
				return fmt.Errorf("%s: SS-PROCFS-V6ONLY missing held socket witness %q in jailed stdout", opts.RowID, tok)
			}
		}
		return nil

	case "LSOF-SOCKET-INODE-MASKED":
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: LSOF-SOCKET-INODE-MASKED received gate refusal (exit=%d stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		if jailed.Exit != ctrl.Exit && jailed.Exit != 1 {
			return fmt.Errorf("%s: LSOF-SOCKET-INODE-MASKED unexpected exit %d (stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		if jailed.Exit == ctrl.Exit && jailed.Stdout == ctrl.Stdout && jailed.Stderr == ctrl.Stderr {
			return fmt.Errorf("%s: declared expected difference LSOF-SOCKET-INODE-MASKED disappeared", opts.RowID)
		}
		// Reject unexpected crash messages on stderr (only empty or lsof warning lines permitted).
		for _, line := range strings.Split(strings.TrimSpace(jailed.Stderr), "\n") {
			if line == "" {
				continue
			}
			low := strings.ToLower(line)
			if !strings.Contains(low, "lsof:") && !strings.Contains(low, "warning") && !strings.Contains(low, "permission") {
				return fmt.Errorf("%s: LSOF-SOCKET-INODE-MASKED unexpected stderr %q", opts.RowID, line)
			}
		}
		return nil

	case "DMESG-CAP-RESTRICTED":
		if jailed.Exit == 0 && jailed.Stdout == ctrl.Stdout && jailed.Stderr == ctrl.Stderr {
			return fmt.Errorf("%s: declared expected difference DMESG-CAP-RESTRICTED disappeared", opts.RowID)
		}
		if jailed.Exit == 0 {
			return fmt.Errorf("%s: DMESG-CAP-RESTRICTED expected denied exit, got 0", opts.RowID)
		}
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: DMESG-CAP-RESTRICTED received gate refusal (exit=%d stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		if !strings.Contains(strings.ToLower(jailed.Stderr), "operation not permitted") && !strings.Contains(strings.ToLower(jailed.Stderr), "permission denied") {
			return fmt.Errorf("%s: DMESG-CAP-RESTRICTED unexpected stderr %q", opts.RowID, jailed.Stderr)
		}
		return nil

	case "ENV-JAIL-PATH-OR-SANDBOX":
		if jailed.Exit != ctrl.Exit || jailed.Stderr != ctrl.Stderr {
			return fmt.Errorf("%s: ENV diff exit/stderr mismatch: ctrl=(%d,%q) jailed=(%d,%q)", opts.RowID, ctrl.Exit, ctrl.Stderr, jailed.Exit, jailed.Stderr)
		}
		if jailed.Stdout == ctrl.Stdout {
			return fmt.Errorf("%s: declared expected difference ENV-JAIL-PATH-OR-SANDBOX disappeared", opts.RowID)
		}
		for _, tok := range opts.WitnessTokens {
			if !strings.Contains(jailed.Stdout, tok) {
				return fmt.Errorf("%s: env jailed stdout missing witness %q", opts.RowID, tok)
			}
		}
		return nil

	case "PING-NO-RAW-SOCKET":
		if jailed.Exit == 0 {
			return fmt.Errorf("%s: declared expected difference PING-NO-RAW-SOCKET disappeared (ping succeeded jailed without ping_group_range)", opts.RowID)
		}
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: PING-NO-RAW-SOCKET received gate refusal (exit=%d stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		lowErr := strings.ToLower(jailed.Stderr)
		if !strings.Contains(lowErr, "sock_raw") && !strings.Contains(lowErr, "operation not permitted") && !strings.Contains(lowErr, "permission denied") && !strings.Contains(lowErr, "cap_net_raw") {
			return fmt.Errorf("%s: PING-NO-RAW-SOCKET unexpected stderr %q", opts.RowID, jailed.Stderr)
		}
		return nil

	case "ABI-LT6-SELF-SIGNAL":
		if ctrl.Exit != 0 {
			return fmt.Errorf("%s: ABI-LT6-SELF-SIGNAL control must succeed unjailed, got exit=%d stderr=%q", opts.RowID, ctrl.Exit, ctrl.Stderr)
		}
		if jailed.Exit == 0 {
			return fmt.Errorf("%s: declared expected difference ABI-LT6-SELF-SIGNAL disappeared (exited 0)", opts.RowID)
		}
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: ABI-LT6-SELF-SIGNAL received gate refusal (exit=%d stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		if !strings.Contains(jailed.Stderr, "kill: Operation not permitted") {
			return fmt.Errorf("%s: ABI-LT6-SELF-SIGNAL missing expected kill EPERM diagnostic in stderr %q", opts.RowID, jailed.Stderr)
		}
		if opts.ExtraDiffCheck != nil {
			if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
				return fmt.Errorf("%s: %w", opts.RowID, err)
			}
		}
		return nil

	case "BIND9-UNIX-PROBE-WARN":
		if ctrl.Exit != 0 {
			return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN control must succeed unjailed, got exit=%d stderr=%q", opts.RowID, ctrl.Exit, ctrl.Stderr)
		}
		if jailed.Exit == 77 || strings.Contains(jailed.Stderr, "read jail unavailable") {
			return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN received gate refusal (exit=%d stderr=%q)", opts.RowID, jailed.Exit, jailed.Stderr)
		}
		if jailed.Exit != ctrl.Exit {
			return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN exit mismatch: control=%d jailed=%d (stderr=%q)", opts.RowID, ctrl.Exit, jailed.Exit, truncate(jailed.Stderr, 160))
		}
		if normalizeStderr(opts.Comparator, ctrl.Stderr) != "" {
			return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN expects empty control stderr, got %q", opts.RowID, truncate(ctrl.Stderr, 160))
		}
		normJailedErr := normalizeStderr(opts.Comparator, jailed.Stderr)
		if normJailedErr == "" {
			return fmt.Errorf("%s: declared expected difference BIND9-UNIX-PROBE-WARN disappeared (empty jailed stderr)", opts.RowID)
		}
		for _, line := range strings.Split(normJailedErr, "\n") {
			if !bind9UnixProbeWarnRE.MatchString(line) {
				return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN unexpected stderr line %q", opts.RowID, line)
			}
		}
		for _, tok := range opts.WitnessTokens {
			if !strings.Contains(jailed.Stdout, tok) {
				return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN jailed stdout missing required witness %q (stdout=%q)", opts.RowID, tok, truncate(jailed.Stdout, 240))
			}
		}
		if jailed.Stdout != ctrl.Stdout {
			return fmt.Errorf("%s: BIND9-UNIX-PROBE-WARN stdout mismatch:\ncontrol: %q\njailed:  %q", opts.RowID, truncate(ctrl.Stdout, 300), truncate(jailed.Stdout, 300))
		}
		if opts.ExtraDiffCheck != nil {
			if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
				return fmt.Errorf("%s: %w", opts.RowID, err)
			}
		}
		return nil

	case "STAT-SELINUX-RO-MOUNT":
		if jailed.Exit != ctrl.Exit || jailed.Stderr != ctrl.Stderr {
			return fmt.Errorf("%s: STAT-SELINUX-RO-MOUNT exit/stderr mismatch: ctrl=(%d,%q) jailed=(%d,%q)", opts.RowID, ctrl.Exit, ctrl.Stderr, jailed.Exit, jailed.Stderr)
		}
		if !strings.Contains(ctrl.Stdout, "\nContext: ") {
			return fmt.Errorf("%s: STAT-SELINUX-RO-MOUNT requires Context: line in control stdout", opts.RowID)
		}
		if strings.Contains(jailed.Stdout, "\nContext: ") {
			return fmt.Errorf("%s: declared expected difference STAT-SELINUX-RO-MOUNT disappeared (Context: present jailed)", opts.RowID)
		}
		// Stripping the single Context: line from control must match jailed byte-for-byte.
		var stripped []string
		for _, line := range strings.Split(ctrl.Stdout, "\n") {
			if strings.HasPrefix(line, "Context: ") {
				continue
			}
			stripped = append(stripped, line)
		}
		if strings.Join(stripped, "\n") != jailed.Stdout {
			return fmt.Errorf("%s: STAT-SELINUX-RO-MOUNT non-Context mismatch:\ncontrol(stripped): %q\njailed:            %q", opts.RowID, truncate(strings.Join(stripped, "\n"), 300), truncate(jailed.Stdout, 300))
		}
		return nil
	}

	if opts.ExpectedDiff != "" {
		return fmt.Errorf("%s: unhandled expected_diff category %q", opts.RowID, opts.ExpectedDiff)
	}

	// No expected difference: exit code, stderr, witnesses, and projected stdout MUST agree.
	if jailed.Exit != ctrl.Exit {
		return fmt.Errorf("%s: exit mismatch: control=%d jailed=%d (ctrlStderr=%q jailedStderr=%q)", opts.RowID, ctrl.Exit, jailed.Exit, truncate(ctrl.Stderr, 160), truncate(jailed.Stderr, 160))
	}
	if opts.ExpectedExit == "zero" && ctrl.Exit != 0 {
		return fmt.Errorf("%s: expected exit 0, got %d (stderr=%q)", opts.RowID, ctrl.Exit, truncate(ctrl.Stderr, 160))
	}
	if opts.ExpectedExit == "nonzero" && ctrl.Exit == 0 {
		return fmt.Errorf("%s: expected non-zero exit, got 0", opts.RowID)
	}

	// Compare stderr independently (dropped or spurious stderr fails!).
	if normalizeStderr(opts.Comparator, ctrl.Stderr) != normalizeStderr(opts.Comparator, jailed.Stderr) {
		return fmt.Errorf("%s: stderr mismatch: control=%q jailed=%q", opts.RowID, truncate(ctrl.Stderr, 200), truncate(jailed.Stderr, 200))
	}

	// Verify witnesses in jailed output too.
	for _, tok := range opts.WitnessTokens {
		if !strings.Contains(jailed.Stdout, tok) && !strings.Contains(jailed.Stderr, tok) {
			return fmt.Errorf("%s: jailed output missing required witness %q (stdout=%q stderr=%q)", opts.RowID, tok, truncate(jailed.Stdout, 240), truncate(jailed.Stderr, 240))
		}
	}

	// Compare projected stdout by comparator.
	wantOut, gotOut, err := projectOutputs(opts.Comparator, ctrl.Stdout, jailed.Stdout, opts)
	if err != nil {
		return fmt.Errorf("%s: %w", opts.RowID, err)
	}
	if wantOut != gotOut {
		return fmt.Errorf("%s: stdout mismatch (%s):\ncontrol: %q\njailed:  %q", opts.RowID, opts.Comparator, truncate(wantOut, 300), truncate(gotOut, 300))
	}
	if opts.ExtraDiffCheck != nil {
		if err := opts.ExtraDiffCheck(ctrl, jailed); err != nil {
			return fmt.Errorf("%s: %w", opts.RowID, err)
		}
	}
	return nil
}

func normalizeStderr(comp, s string) string {
	return strings.TrimRight(s, "\r\n")
}

func projectOutputs(comp, ctrl, jailed string, opts CompareOptions) (string, string, error) {
	switch comp {
	case "exact", "nonzero_diff", "net_allow", "follow_nonce", "systemctl_show", "docker_logs", "locate_entries":
		return ctrl, jailed, nil
	case "net_allow_rtt":
		// Ping/traceroute emit dynamic RTT numbers; normalize digits while preserving
		// non-empty structure (exact exit, stderr, and WitnessTokens are enforced by Compare).
		if strings.TrimSpace(ctrl) == "" || strings.TrimSpace(jailed) == "" {
			return "", "", errors.New("net_allow_rtt empty output")
		}
		return procMemNumRE.ReplaceAllString(ctrl, "N"), procMemNumRE.ReplaceAllString(jailed, "N"), nil
	case "ip_lifetimes":
		return ipLifetimesRE.ReplaceAllString(ctrl, "lifetimes"), ipLifetimesRE.ReplaceAllString(jailed, "lifetimes"), nil
	case "ls_entries":
		return normalizeLSEntries(ctrl), normalizeLSEntries(jailed), nil
	case "ps_stable":
		return projectPSStable(ctrl, jailed, opts.StablePSPIDs)
	case "top_pid", "pgrep_pid":
		return projectPIDPresent(ctrl, jailed, opts.WitnessTokens)
	case "netstat_socket":
		return normalizeSocketLines(ctrl), normalizeSocketLines(jailed), nil
	case "systemctl_status":
		return projectSystemctlStatus(ctrl), projectSystemctlStatus(jailed), nil
	case "systemctl_units":
		return projectSystemctlUnits(ctrl), projectSystemctlUnits(jailed), nil
	case "docker_ps":
		c, err := projectDockerPS(ctrl)
		if err != nil {
			return "", "", fmt.Errorf("control docker ps: %w", err)
		}
		j, err := projectDockerPS(jailed)
		if err != nil {
			return "", "", fmt.Errorf("jailed docker ps: %w", err)
		}
		return c, j, nil
	case "docker_version":
		c, err := projectDockerVersion(ctrl)
		if err != nil {
			return "", "", fmt.Errorf("control docker version: %w", err)
		}
		j, err := projectDockerVersion(jailed)
		if err != nil {
			return "", "", fmt.Errorf("jailed docker version: %w", err)
		}
		return c, j, nil
	case "docker_inspect":
		c, err := projectDockerInspect(ctrl)
		if err != nil {
			return "", "", fmt.Errorf("control docker inspect: %w", err)
		}
		j, err := projectDockerInspect(jailed)
		if err != nil {
			return "", "", fmt.Errorf("jailed docker inspect: %w", err)
		}
		return c, j, nil
	case "docker_images":
		return projectSortedLines(ctrl), projectSortedLines(jailed), nil
	case "docker_stats":
		c, err := projectDockerStats(ctrl)
		if err != nil {
			return "", "", fmt.Errorf("control docker stats: %w", err)
		}
		j, err := projectDockerStats(jailed)
		if err != nil {
			return "", "", fmt.Errorf("jailed docker stats: %w", err)
		}
		return c, j, nil
	case "docker_top":
		return projectDockerTop(ctrl), projectDockerTop(jailed), nil
	case "timedatectl":
		return projectTimedatectl(ctrl), projectTimedatectl(jailed), nil
	case "journal_bounded":
		return strings.TrimSpace(ctrl), strings.TrimSpace(jailed), nil
	case "env_subset":
		return projectEnvSubset(ctrl, jailed)
	case "uptime_shape":
		return projectUptimeShape(ctrl), projectUptimeShape(jailed), nil
	case "free_shape":
		return projectFreeShape(ctrl), projectFreeShape(jailed), nil
	case "date_shape":
		return projectDateShape(ctrl), projectDateShape(jailed), nil
	case "last_w_who":
		return projectFirstLineHeader(ctrl), projectFirstLineHeader(jailed), nil
	case "du_shape":
		return strings.TrimSpace(ctrl), strings.TrimSpace(jailed), nil
	case "dmesg_bounded":
		// When both control and jailed failed identically (e.g. non-root dmesg_restrict=1),
		// stdout is legitimately empty while stderr was already matched byte-for-byte above.
		if strings.TrimSpace(ctrl) == "" && strings.TrimSpace(jailed) == "" {
			return "", "", nil
		}
		if strings.TrimSpace(ctrl) == "" || strings.TrimSpace(jailed) == "" {
			return "", "", errors.New("dmesg empty output mismatch")
		}
		return "nonempty", "nonempty", nil
	default:
		return ctrl, jailed, nil
	}
}

func normalizeDF(s string) string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 {
			lines = append(lines, fields[0]+" "+fields[1]+" "+fields[len(fields)-1])
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func normalizeLSEntries(s string) string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 9 {
			lines = append(lines, fields[0][:1]+" "+strings.Join(fields[8:], " "))
		} else if len(fields) > 0 && fields[0] != "total" {
			lines = append(lines, line)
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func projectPSStable(ctrl, jailed string, pids []string) (string, string, error) {
	parse := func(out string) map[string]string {
		rows := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 11 && f[1] != "PID" {
				rows[f[1]] = f[0] + " " + strings.Join(f[10:], " ")
			}
		}
		return rows
	}
	if !strings.Contains(strings.SplitN(jailed, "\n", 2)[0], "PID") {
		return "", "", errors.New("ps header missing in jailed output")
	}
	cRows, jRows := parse(ctrl), parse(jailed)
	if len(pids) == 0 {
		return "", "", errors.New("ps_stable requires at least one required PID")
	}
	var cOut, jOut []string
	for _, pid := range pids {
		cv, ok := cRows[pid]
		if !ok {
			return "", "", fmt.Errorf("ps control missing required PID %s", pid)
		}
		jv, ok := jRows[pid]
		if !ok {
			return "", "", fmt.Errorf("ps jailed missing required PID %s", pid)
		}
		cOut = append(cOut, pid+" "+cv)
		jOut = append(jOut, pid+" "+jv)
	}
	sort.Strings(cOut)
	sort.Strings(jOut)
	return strings.Join(cOut, "\n"), strings.Join(jOut, "\n"), nil
}

func projectPIDPresent(ctrl, jailed string, witnesses []string) (string, string, error) {
	if len(witnesses) == 0 {
		return "", "", errors.New("pid comparator requires witness PID")
	}
	for _, w := range witnesses {
		if !slices.Contains(strings.Fields(ctrl), w) {
			return "", "", fmt.Errorf("control missing PID %s", w)
		}
		if !slices.Contains(strings.Fields(jailed), w) {
			return "", "", fmt.Errorf("jailed missing PID %s", w)
		}
	}
	return strings.Join(witnesses, ","), strings.Join(witnesses, ","), nil
}

func normalizeSocketLines(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && (f[0] == "tcp" || f[0] == "tcp6") {
			state := ""
			if len(f) >= 6 {
				state = f[5]
			}
			out = append(out, f[0]+" "+f[3]+" "+state)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func projectSystemctlStatus(out string) string {
	lines := strings.Split(out, "\n")
	if len(lines) == 0 {
		return ""
	}
	projected := []string{lines[0]}
	for _, line := range lines {
		f := strings.Fields(line)
		switch {
		case len(f) > 0 && f[0] == "Loaded:":
			projected = append(projected, strings.TrimSpace(line))
		case len(f) > 1 && f[0] == "Active:":
			projected = append(projected, "Active: "+f[1])
		}
	}
	return strings.Join(projected, "\n")
}

func projectSystemctlUnits(out string) string {
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && strings.HasSuffix(f[0], ".service") {
			rows = append(rows, f[0]+" "+f[1]+" "+f[2])
		}
	}
	sort.Strings(rows)
	return strings.Join(rows, "\n")
}

func projectDockerPS(out string) (string, error) {
	if strings.TrimSpace(out) == "" {
		return "", nil
	}
	var rows []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var c struct{ ID, Names, Image string }
		if err := json.Unmarshal([]byte(line), &c); err != nil || c.ID == "" {
			return "", fmt.Errorf("unparsed docker ps row %q", line)
		}
		rows = append(rows, c.ID+" "+c.Names+" "+c.Image)
	}
	sort.Strings(rows)
	return strings.Join(rows, "\n"), nil
}

func projectDockerVersion(out string) (string, error) {
	var v struct {
		Client struct{ Version string }
		Server struct {
			Version    string
			APIVersion string `json:"ApiVersion"`
		}
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.Server.APIVersion == "" {
		return "", fmt.Errorf("unparsed docker version: %q", truncate(out, 200))
	}
	return v.Client.Version + " " + v.Server.Version + " " + v.Server.APIVersion, nil
}

func projectDockerInspect(out string) (string, error) {
	var items []struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		Image string `json:"Image"`
	}
	if err := json.Unmarshal([]byte(out), &items); err != nil || len(items) == 0 || items[0].ID == "" {
		return "", fmt.Errorf("unparsed docker inspect: %q", truncate(out, 200))
	}
	var rows []string
	for _, it := range items {
		rows = append(rows, it.ID+" "+it.Name+" "+it.Image)
	}
	sort.Strings(rows)
	return strings.Join(rows, "\n"), nil
}

func projectDockerStats(out string) (string, error) {
	if strings.TrimSpace(out) == "" {
		return "", errors.New("empty docker stats output")
	}
	var rows []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var s struct {
			ID   string `json:"ID"`
			Name string `json:"Name"`
		}
		if err := json.Unmarshal([]byte(line), &s); err == nil && (s.ID != "" || s.Name != "") {
			rows = append(rows, s.ID+" "+s.Name)
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 2 {
			if f[0] == "CONTAINER" {
				continue
			}
			rows = append(rows, f[0]+" "+f[1])
		}
	}
	if len(rows) == 0 {
		return "", errors.New("no container rows in docker stats")
	}
	sort.Strings(rows)
	return strings.Join(rows, "\n"), nil
}

func projectDockerTop(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 {
		return ""
	}
	// Keep header + PID/CMD column (skip live CPU time columns).
	res := []string{strings.Join(strings.Fields(lines[0]), " ")}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) >= 2 {
			res = append(res, f[1]+" "+f[len(f)-1])
		}
	}
	return strings.Join(res, "\n")
}

func projectSortedLines(out string) string {
	var rows []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			rows = append(rows, t)
		}
	}
	sort.Strings(rows)
	return strings.Join(rows, "\n")
}

func projectTimedatectl(out string) string {
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "Time zone:") || strings.HasPrefix(t, "RTC in local TZ:") {
			rows = append(rows, t)
		}
	}
	return strings.Join(rows, "\n")
}

func projectEnvSubset(ctrl, jailed string) (string, string, error) {
	// Parse KEY=VALUE lines; require PATH and any explicit test variables (e.g. FOO=bar) to match.
	parse := func(s string) map[string]string {
		m := map[string]string{}
		for _, line := range strings.Split(s, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				m[k] = v
			}
		}
		return m
	}
	cm, jm := parse(ctrl), parse(jailed)
	if cm["PATH"] == "" || jm["PATH"] == "" {
		return "", "", errors.New("env output missing PATH")
	}
	keys := []string{"PATH"}
	if _, ok := cm["FOO"]; ok {
		keys = append(keys, "FOO")
	}
	if _, ok := cm["LANG"]; ok {
		keys = append(keys, "LANG")
	}
	var cs, js []string
	for _, k := range keys {
		cs = append(cs, k+"="+cm[k])
		js = append(js, k+"="+jm[k])
	}
	return strings.Join(cs, "\n"), strings.Join(js, "\n"), nil
}

func projectUptimeShape(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var projected []string
	for _, line := range lines {
		if strings.Contains(line, "load average:") {
			projected = append(projected, "uptime:load-average")
		} else if t := strings.TrimSpace(line); t != "" {
			projected = append(projected, t)
		}
	}
	return strings.Join(projected, "\n")
}

func projectFreeShape(out string) string {
	var labels []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && (f[0] == "Mem:" || f[0] == "Swap:") {
			labels = append(labels, f[0])
		}
	}
	return strings.Join(labels, ",")
}

func projectDateShape(out string) string {
	f := strings.Fields(out)
	if len(f) >= 4 {
		// Day-of-week, month, timezone, year stay constant across a <1s pair.
		return f[0] + " " + f[1] + " " + f[len(f)-1]
	}
	return strings.TrimSpace(out)
}

func projectFirstLineHeader(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return ""
	}
	first := lines[0]
	// For `w` ("08:12:01 up ...") normalize dynamic clock/load header; for `ps` / `last`
	// preserve the actual header column names/first token so corrupted output fails!
	if strings.Contains(first, "load average:") {
		if len(lines) >= 2 {
			return "w:load-average\n" + strings.Join(strings.Fields(lines[1]), " ")
		}
		return "w:load-average"
	}
	return strings.Join(strings.Fields(first), " ")
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
