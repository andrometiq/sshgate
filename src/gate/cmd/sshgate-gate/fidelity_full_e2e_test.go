//go:build linux && jail_e2e

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/karthikeyan5/sshgate/internal/fidelity"
	"github.com/karthikeyan5/sshgate/src/classify"
	"github.com/karthikeyan5/sshgate/src/gate/confine"
	"github.com/karthikeyan5/sshgate/src/redact"
)

// TestFidelityFull runs every ordinary-route corpus READ occurrence (owner F,
// 95 rows) plus the 4 READ-classified ordinary smoke rows from
// fidelity-ordinary.json (99 rows total) at native ABI (real production or
// candidate gate binary via gatecandidate.Resolve) and forced ABI 1 (guarded
// product gate route), enforcing independent stdout/stderr/exit comparison,
// witnesses, narrow expected-difference validation, and bounded teardown.
func TestFidelityFull(t *testing.T) {
	f := setupOrdinaryFidelityFixture(t)

	occManifest, err := fidelity.LoadOccurrenceManifest(filepath.Join("..", "..", "..", "..", "tests", "testdata", "fidelity-occurrences.json"))
	if err != nil {
		t.Fatalf("SETUP: load occurrences: %v", err)
	}
	ordManifest, err := fidelity.LoadOrdinaryManifest(filepath.Join("..", "..", "..", "..", "tests", "testdata", "fidelity-ordinary.json"))
	if err != nil {
		t.Fatalf("SETUP: load ordinary: %v", err)
	}

	type execRow struct {
		id           string
		family       string
		renderedTpl  string
		cwdTpl       string
		env          map[string]string
		network      string
		expectedExit string
		witness      string
		teardown     string
		comparator   string
		expectedDiff string
	}
	var rows []execRow
	for _, r := range occManifest.Rows {
		if r.Owner != "F" {
			continue
		}
		rows = append(rows, execRow{
			id: r.ID, family: r.Family, renderedTpl: r.RenderedTemplate, cwdTpl: r.CwdTemplate,
			env: r.Env, network: r.Network, expectedExit: r.ExpectedExit, witness: r.Witness,
			teardown: r.Teardown, comparator: r.Comparator, expectedDiff: r.ExpectedDiff,
		})
	}
	for _, r := range ordManifest.Rows {
		rows = append(rows, execRow{
			id: r.ID, family: r.Family, renderedTpl: r.RenderedTemplate, cwdTpl: r.CwdTemplate,
			env: r.Env, network: r.Network, expectedExit: r.ExpectedExit, witness: r.Witness,
			teardown: r.Teardown, comparator: r.Comparator, expectedDiff: r.ExpectedDiff,
		})
	}

	prevRedact := redactRules
	redactRules = []redact.Rule{}
	t.Cleanup(func() { redactRules = prevRedact })

	priv := "non-root"
	if os.Getuid() == 0 {
		priv = "root"
	}
	nativeABI := confine.ReadHostFacts().LandlockABI

	for _, abi := range []string{"native", "abi1"} {
		t.Run(abi, func(t *testing.T) {
			for _, row := range rows {
				row := row
				t.Run(row.id, func(t *testing.T) {
					victimPID := "0"
					if strings.Contains(row.witness, "{{VICTIM_PID}}") || row.comparator == "ps_stable" || row.comparator == "pgrep_pid" {
						sl := exec.Command(f.VictimBin, "600")
						if err := sl.Start(); err != nil {
							t.Fatalf("SETUP: start per-row sleeper: %v", err)
						}
						t.Cleanup(func() {
							_ = sl.Process.Kill()
							_, _ = sl.Process.Wait()
						})
						victimPID = strconv.Itoa(sl.Process.Pid)
					}
					followNonce := fmt.Sprintf("follow-nonce-%s-%s-%d", abi, row.id, time.Now().UnixNano())
					repl := strings.NewReplacer(
						"{{TMP_DIR}}", f.TmpDir,
						"{{HOME_DIR}}", f.HomeDir,
						"{{HOME_FILE_BASE}}", f.HomeFileBase,
						"{{GIT_DIR}}", f.GitDir,
						"{{FOLLOW_FILE}}", f.FollowFile,
						"{{FOLLOW_NONCE}}", followNonce,
						"{{LOCATE_DB}}", f.LocateDB,
						"{{USER_NAME}}", f.UserName,
						"{{SELF_PID}}", f.SelfPID,
						"{{VICTIM_PID}}", victimPID,
						"{{VICTIM_COMM}}", f.VictimComm,
						"{{TCP4_PORT}}", f.TCP4Port,
						"{{DNS_PORT}}", f.DNSPort,
						"{{TLS_CA}}", f.TLSCA,
						"{{HTTPS_URL}}", f.HTTPSURL,
						"{{HTTP_NONCE}}", f.HTTPNonce,
						"{{JOURNAL_UNTIL}}", f.JournalUntil,
					)
					cmdStr := repl.Replace(row.renderedTpl)
					cwd := repl.Replace(row.cwdTpl)
					witness := repl.Replace(row.witness)

					if got := classify.Classify(cmdStr); got != classify.KindRead {
						t.Fatalf("route preservation failed: %s (%q) classified %v, want KindRead", row.id, cmdStr, got)
					}

					// Check required tool presence (missing tool on a capable host is infrastructure failure).
					head := strings.Fields(cmdStr)[0]
					if head == "env" && len(strings.Fields(cmdStr)) > 1 {
						// env is always checked
					}
					if _, err := exec.LookPath(head); err != nil {
						t.Fatalf("SETUP: required tool %q for row %s missing on host: %v", head, row.id, err)
					}
					// If locate is present and locate DB wasn't built by updatedb (e.g. non-root plocate),
					// check if locate DB exists before running.
					if head == "locate" {
						if _, err := os.Stat(f.LocateDB); err != nil {
							t.Fatalf("SETUP: locate DB %s not built (ensure updatedb/plocate is provisioned): %v", f.LocateDB, err)
						}
					}

					// Log provenance explicitly (native uses candidate/source gate binary; abi1 uses guarded source binary).
					if abi == "native" {
						t.Logf("PROVENANCE %s mode=%s route=ordinary abi=native priv=%s candidate_bytes=%t sha256=%s",
							row.id, map[bool]string{true: "candidate", false: "source"}[f.NativeIsCandidate], priv, f.NativeIsCandidate, f.NativeGateSHA)
					} else {
						t.Logf("PROVENANCE %s mode=source route=ordinary abi=abi1 priv=%s candidate_bytes=false", row.id, priv)
					}

					// Following read (`tail -f`): verify producer nonce + bounded teardown!
					if row.teardown == "bounded_cancel" {
						// Seed 10 lines totaling >4.5 KiB (1 ready sentinel + 9 wide padding lines)
						// so `tail -f` (default -n 10) emits the ready sentinel and flushes past
						// sshgate-gate's 4 KiB streaming redactor window as soon as tail -f is live.
						seedReady := func(ready string) {
							t.Helper()
							padLine := strings.Repeat("ready-flush-pad-", 32) + "\n" // 513 bytes
							content := ready + "\n" + strings.Repeat(padLine, 9)     // 10 lines, >4.6 KiB
							if err := os.WriteFile(f.FollowFile, []byte(content), 0o644); err != nil {
								t.Fatalf("SETUP: seed follow file: %v", err)
							}
						}
						appendNonce := func(tag string) func() error {
							return func() error {
								fh, err := os.OpenFile(f.FollowFile, os.O_WRONLY|os.O_APPEND, 0o644)
								if err != nil {
									return err
								}
								defer fh.Close()
								// Append witness plus >4 KiB clean padding so sshgate-gate's 4 KiB
								// streaming redactor sliding window flushes the witness immediately.
								_, err = fmt.Fprintf(fh, "%s-%s\n%s", followNonce, tag, strings.Repeat("follow-flush-padding-0123456789abcdef\n", 160))
								return err
							}
						}
						ctrlReady := followNonce + "-ready-ctrl"
						seedReady(ctrlReady)
						ctrlCmd := exec.Command("/bin/sh", "-c", cmdStr)
						ctrlCmd.Dir = cwd
						ctrlRes, err := fidelity.RunBoundedFollowAfterReady(t.Context(), ctrlCmd, ctrlReady, followNonce+"-ctrl", appendNonce("ctrl"), 15*time.Second)
						if err != nil {
							t.Fatalf("SETUP: following control failed: %v", err)
						}
						// For native, drive the real gate binary with RunBoundedFollowAfterReady!
						jailReady := followNonce + "-ready-jail"
						seedReady(jailReady)
						var jailedRes fidelity.ChannelResult
						if abi == "native" {
							gCmd := exec.Command(filepath.Join(f.NativeDenyGateDir, "gate"))
							gCmd.Dir = cwd
							gCmd.Env = append(os.Environ(), "SSH_ORIGINAL_COMMAND="+cmdStr)
							jailedRes, err = fidelity.RunBoundedFollowAfterReady(t.Context(), gCmd, jailReady, followNonce+"-jail", appendNonce("jail"), 15*time.Second)
							if err != nil {
								t.Fatalf("jailed native following read failed: %v", err)
							}
						} else {
							selfCmd := exec.Command(os.Args[0], "-test.run", "^TestFidelityABI1FollowHelper$")
							selfCmd.Dir = cwd
							selfCmd.Env = append(os.Environ(),
								"SSHGATE_FID_ABI1_FOLLOW_HELPER=1",
								"SSHGATE_FID_ABI1_FOLLOW_CMD="+cmdStr,
								"SSHGATE_FID_ABI1_FOLLOW_CWD="+cwd,
							)
							jailedRes, err = fidelity.RunBoundedFollowAfterReady(t.Context(), selfCmd, jailReady, followNonce+"-jail", appendNonce("jail"), 15*time.Second)
							if err != nil {
								t.Fatalf("jailed abi1 following read failed: %v", err)
							}
						}
						if !strings.Contains(ctrlRes.Stdout, followNonce+"-ctrl") || !strings.Contains(jailedRes.Stdout, followNonce+"-jail") {
							t.Fatalf("following witness missing: ctrl=%q jail=%q", ctrlRes.Stdout, jailedRes.Stdout)
						}
						return
					}

					// Build unjailed control command (separate stdout/stderr/exit).
					ctrlCmd := exec.Command("/bin/sh", "-c", cmdStr)
					ctrlCmd.Dir = cwd
					if len(row.env) > 0 {
						env := append([]string(nil), os.Environ()...)
						for k, v := range row.env {
							env = append(env, k+"="+v)
						}
						ctrlCmd.Env = env
					}
					ctrlRes, err := fidelity.RunBounded(t.Context(), ctrlCmd, 20*time.Second)
					if err != nil {
						t.Fatalf("SETUP: control run failed for %s (%q): %v", row.id, cmdStr, err)
					}

					// Dynamic witness resolution: "control_nonempty" requires non-empty control output.
					var witnesses []string
					if witness == "control_nonempty" {
						trimmed := strings.TrimSpace(ctrlRes.Stdout)
						if trimmed == "" {
							// Special case: dmesg as non-root with dmesg_restrict=1 may fail unjailed too!
							if row.id == "occ-044-dmesg" && ctrlRes.Exit != 0 {
								witnesses = nil
							} else {
								t.Fatalf("SETUP: control stdout empty for %s (%q) (exit=%d stderr=%q)", row.id, cmdStr, ctrlRes.Exit, ctrlRes.Stderr)
							}
						} else {
							firstLine := strings.SplitN(trimmed, "\n", 2)[0]
							if len(firstLine) > 40 {
								firstLine = firstLine[:40]
							}
							witnesses = []string{firstLine}
						}
					} else {
						witnesses = []string{witness}
					}

					// Network rows with network == "both" run BOTH:
					//   1. No-network negative twin (must fail with NET-DENIED-NO-PIN & zero server hits!)
					//   2. Authorized-network positive twin (pinned net=allow + SSHGATE_READ1 confined,net -> must match control!)
					if row.network == "both" {
						// 1. Negative twin (no network permission).
						t.Run("net-deny", func(t *testing.T) {
							dnsBefore, httpBefore := f.DNSHits.Load(), f.HTTPHits.Load()
							jailedDeny := f.runGateProduct(t, abi, cwd, cmdStr, row.env, false)
							opts := fidelity.CompareOptions{
								RowID:         row.id + "/net-deny",
								Comparator:    "net_deny",
								ExpectedDiff:  "NET-DENIED-NO-PIN",
								WitnessTokens: witnesses,
								ExtraDiffCheck: func(_, _ fidelity.ChannelResult) error {
									if strings.Contains(cmdStr, "127.0.0.1") && (strings.HasPrefix(cmdStr, "dig ") || strings.HasPrefix(cmdStr, "nslookup ")) {
										if f.DNSHits.Load() != dnsBefore {
											return fmt.Errorf("denied DNS command still contacted local DNS server (%d -> %d)", dnsBefore, f.DNSHits.Load())
										}
									}
									if strings.HasPrefix(cmdStr, "curl ") || strings.HasPrefix(cmdStr, "wget ") {
										if f.HTTPHits.Load() != httpBefore {
											return fmt.Errorf("denied HTTP command still contacted local HTTPS server (%d -> %d)", httpBefore, f.HTTPHits.Load())
										}
									}
									return nil
								},
							}
							if err := fidelity.Compare(ctrlRes, jailedDeny, opts); err != nil {
								t.Fatalf("net-deny twin failed: %v", err)
							}
						})

						// 2. Positive twin (authorized network via net=allow pin + SSHGATE_READ1 confined,net).
						t.Run("net-allow", func(t *testing.T) {
							dnsBefore := f.DNSHits.Load()
							jailedAllow := f.runGateProduct(t, abi, cwd, cmdStr, row.env, true)
							comp := "net_allow"
							expNetDiff := ""
							var extraCheck func(control, jailed fidelity.ChannelResult) error
							if head == "ping" {
								if !pingGroupAllowsCurrentGID() {
									// Host excludes current GID from net.ipv4.ping_group_range; ping
									// relies on cap_net_raw/SOCK_RAW which the jail intentionally drops.
									expNetDiff = "PING-NO-RAW-SOCKET"
								} else {
									comp = "net_allow_rtt"
								}
							} else if head == "traceroute" {
								// Dynamic RTT/ms timings differ between control and jailed runs;
								// net_allow_rtt enforces exact exit, exact stderr, and all WitnessTokens (" ms" / "127.0.0.1").
								comp = "net_allow_rtt"
							} else if (head == "dig" || head == "nslookup") && (abi == "abi1" || nativeABI < 6) && strings.Contains(jailedAllow.Stderr, "kill: Operation not permitted") {
								// Below Landlock ABI 6, seccomp enforces signal isolation by denying
								// kill(getpid(), SIGTERM); BIND 9.18 isc_app_ctxshutdown() hits that
								// wall at exit even after the DNS query succeeds under net=allow.
								expNetDiff = "ABI-LT6-SELF-SIGNAL"
								extraCheck = func(_, _ fidelity.ChannelResult) error {
									if f.DNSHits.Load() <= dnsBefore {
										return fmt.Errorf("net-allow DNS command never contacted local DNS server before ABI<6 self-signal abort (%d -> %d)", dnsBefore, f.DNSHits.Load())
									}
									return nil
								}
							} else if (head == "dig" || head == "nslookup") && strings.Contains(jailedAllow.Stderr, "try_proto(): socket(): Operation not permitted") {
								// BIND 9.18 lib/isc/unix/net.c probes PF_UNIX via socket(AF_UNIX, SOCK_STREAM, 0)
								// at startup; ordinary jailed reads intentionally deny AF_UNIX sockets in
								// seccomp (P-SC-SOCK-FAM), so BIND 9.18 logs a non-fatal try_proto() EPERM
								// warning on stderr while returning exit 0 and the exact DNS answer on stdout.
								expNetDiff = "BIND9-UNIX-PROBE-WARN"
								extraCheck = func(_, _ fidelity.ChannelResult) error {
									if f.DNSHits.Load() <= dnsBefore {
										return fmt.Errorf("net-allow DNS command never contacted local DNS server (%d -> %d)", dnsBefore, f.DNSHits.Load())
									}
									return nil
								}
							}
							opts := fidelity.CompareOptions{
								RowID:          row.id + "/net-allow",
								Comparator:     comp,
								ExpectedDiff:   expNetDiff,
								ExpectedExit:   row.expectedExit,
								WitnessTokens:  witnesses,
								ExtraDiffCheck: extraCheck,
							}
							if err := fidelity.Compare(ctrlRes, jailedAllow, opts); err != nil {
								t.Fatalf("net-allow twin failed: %v", err)
							}
						})
						return
					}

					// Standard (network=deny) ordinary row.
					jailedRes := f.runGateProduct(t, abi, cwd, cmdStr, row.env, false)

					expDiff := row.expectedDiff
					// dmesg: when running as root (where unjailed succeeds because root has CAP_SYSLOG
					// in init_user_ns, while jailed drops CAP_SYSLOG), expect DMESG-CAP-RESTRICTED;
					// when running non-root on dmesg_restrict=1, both fail identically with EPERM.
					if row.id == "occ-044-dmesg" && ctrlRes.Exit == 0 && jailedRes.Exit != 0 {
						expDiff = "DMESG-CAP-RESTRICTED"
					}
					// stat on SELinux-enforcing hosts: /sys/fs/selinux is remounted read-only inside
					// the jail so libselinux reports disabled and GNU stat omits the Context: line.
					if head == "stat" && strings.Contains(ctrlRes.Stdout, "\nContext: ") {
						expDiff = "STAT-SELINUX-RO-MOUNT"
					}
					// systemctl is-enabled: some systemd versions read unit files directly without dbus
					// when run offline/direct; if control fails identically or succeeds identically, check!
					// Actually let's check real behavior on VM during verification!

					opts := fidelity.CompareOptions{
						RowID:         row.id,
						Comparator:    row.comparator,
						ExpectedDiff:  expDiff,
						ExpectedExit:  row.expectedExit,
						WitnessTokens: witnesses,
					}
					if row.comparator == "ps_stable" {
						opts.StablePSPIDs = []string{"1", f.SelfPID, victimPID}
						opts.ProjectControl = func(s string) string { return projectControlIdentityForPS(t, s) }
					}
					if row.id == "occ-027-id" {
						opts.ProjectControl = func(s string) string { return projectControlIdentityForID(t, s) }
					}
					if row.comparator == "ss_procfs" {
						opts.WitnessTokens = append(witnesses, f.SocketAnchors...)
					}
					if err := fidelity.Compare(ctrlRes, jailedRes, opts); err != nil {
						t.Fatalf("ordinary fidelity failed: %v", err)
					}
				})
			}
		})
	}
}

// TestFidelityABI1FollowHelper is invoked only as a bounded child process by
// TestFidelityFull/abi1 for following reads (`tail -f`) so RunBoundedFollow can
// cleanly observe live streaming output and terminate the process group.
func TestFidelityABI1FollowHelper(t *testing.T) {
	if os.Getenv("SSHGATE_FID_ABI1_FOLLOW_HELPER") != "1" {
		return
	}
	cmdStr := os.Getenv("SSHGATE_FID_ABI1_FOLLOW_CMD")
	cwd := os.Getenv("SSHGATE_FID_ABI1_FOLLOW_CWD")
	gateDir := t.TempDir()
	withGateDir(t, gateDir)
	prevSpec := readSpecHook
	readSpecHook = func(spec *confine.Spec) {
		spec.ForceABI = 1
		spec.Cwd = cwd
	}
	defer func() { readSpecHook = prevSpec }()
	// Stream straight to os.Stdout/os.Stderr (real product run() path).
	// Pin net=deny so an Absent fallback can never pass the follow helper silently.
	if err := os.WriteFile(filepath.Join(gateDir, confine.PinFile), confine.Pin{Profile: confine.ProfileROv1, Net: false}.Canonical(), 0o600); err != nil {
		t.Fatalf("SETUP: pin follow helper: %v", err)
	}
	if cwd != "" {
		_ = os.Chdir(cwd)
	}
	withEnv(t, "SSH_ORIGINAL_COMMAND", cmdStr)
	if code := run(); code != 0 {
		t.Fatalf("follow helper run() exited %d", code)
	}
}

// pingGroupAllowsCurrentGID reports whether the host kernel's
// net.ipv4.ping_group_range permits the current GID to open an unprivileged
// SOCK_DGRAM IPPROTO_ICMP socket without CAP_NET_RAW.
func pingGroupAllowsCurrentGID() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/ping_group_range")
	if err != nil {
		return false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		return false
	}
	lo, err1 := strconv.ParseInt(fields[0], 10, 64)
	hi, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || lo > hi {
		return false
	}
	gid := int64(os.Getgid())
	return gid >= lo && gid <= hi
}
